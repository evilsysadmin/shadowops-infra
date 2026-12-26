import datetime as dt
import json
from pathlib import Path
import sys
from types import SimpleNamespace as NS
from unittest import TestCase
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import oci_production_host_load as p

END = dt.datetime(2026, 12, 24, 12, 0, tzinfo=dt.timezone.utc)
START = END - (p.WINDOWS["7d"] + 1) * p.STEP
RESOURCE = "ocid1.instance.oc1.eu-frankfurt-1.fixed"
COMPARTMENT = "opaque-compartment-id"


def point(stamp, value):
    return NS(timestamp=stamp, value=value)


def stream(name, values, resource=RESOURCE, compartment=COMPARTMENT, namespace=p.NAMESPACE):
    return NS(name=name, namespace=namespace, compartment_id=compartment,
              dimensions={"resourceId": resource}, aggregated_datapoints=values)


class LoadHistoryTests(TestCase):
    def test_fixed_aligned_delayed_end(self):
        self.assertEqual(p.end_time(END + dt.timedelta(minutes=12, seconds=38)), END)

    def test_exact_complete_and_partial_cpu_coverage(self):
        points = {END - i*p.STEP: (90 if i == 30 else 10) for i in range(1,289)}
        summary = p.summarize(points, END, 288, False, "observed", True)
        self.assertEqual(summary["status"], "complete")
        self.assertEqual(summary["coverage_pct"], 100)
        self.assertEqual(summary["peak"], 90)
        self.assertEqual(summary["p95"], 10)
        self.assertEqual(summary["intervals_ge_80_pct"], 1)
        self.assertEqual(summary["intervals_ge_95_pct"], 0)
        points.pop(END - p.STEP)
        summary = p.summarize(points, END, 288, False, "observed", True)
        self.assertEqual(summary["status"], "partial")
        self.assertEqual(summary["samples"], 287)

    def test_absence_denial_and_true_zero_are_different(self):
        for state, expected in (("observed","missing"), ("unavailable","unavailable"), ("not-authorized-or-not-found","not-authorized-or-not-found"), ("invalid","invalid")):
            got = p.summarize({}, END, 288, False, state, True)
            self.assertEqual(got["status"], expected)
            self.assertIsNone(got["mean"])
            self.assertIsNone(got["intervals_ge_80_pct"])
        points = {END-p.STEP:0}
        self.assertEqual(p.summarize(points,END,288,False,"observed")["mean"],0)

    def test_counter_resets_and_gaps_excluded(self):
        points = {END-7*p.STEP:3000, END-6*p.STEP:3600, END-5*p.STEP:100,
                  END-4*p.STEP:400, END-2*p.STEP:1000, END-p.STEP:1100}
        got = p.summarize(points, END, 6, True, "observed")
        self.assertEqual(got["samples"], 3)
        self.assertEqual(got["counter_decreases_excluded"], 1)
        self.assertEqual(got["peak"], 2)
        self.assertEqual(got["mean"], 1.111)
        self.assertEqual(got["status"], "partial")

    def test_no_double_count_end_boundary(self):
        rows = [stream("CpuUtilization", [point(START, 1),point(END-p.STEP, 2),point(END, 3)])]
        result = p.parse_points(rows, "CpuUtilization", RESOURCE, COMPARTMENT, START, END, 100)
        self.assertNotIn(END, result)
        self.assertEqual(result[END-p.STEP],2)

    def test_reject_bad_stream_or_point(self):
        valid = stream("CpuUtilization", [point(START,10)])
        bad = [
            [valid, valid], [stream("CpuUtilization",[],resource="wrong")],
            [stream("other",[])], [stream("CpuUtilization",[], compartment="wrong")],
            [stream("CpuUtilization",[],namespace="other")],
            [stream("CpuUtilization",[point(START,10),point(START,20)])],
        ]
        for value in (True, float("nan"), float("inf"), -1, 101, "10"):
            bad.append([stream("CpuUtilization",[point(START,value)])])
        for stamp in (START-p.STEP,END+p.STEP,START+dt.timedelta(seconds=1),START.replace(tzinfo=None)):
            bad.append([stream("CpuUtilization",[point(stamp,10)])])
        for rows in bad:
            with self.subTest(rows=len(rows)):
                with self.assertRaises(p.InvalidSeries):
                    p.parse_points(rows, "CpuUtilization", RESOURCE, COMPARTMENT, START, END, 100)

    def test_observe_only_fixed_resource_and_bounded_aggregate(self):
        sdk = Mock()
        sdk.monitoring.models.SummarizeMetricsDataDetails.side_effect = lambda **kwargs: NS(**kwargs)
        client = sdk.monitoring.MonitoringClient.return_value
        client.summarize_metrics_data.side_effect = [
            NS(data=[stream("CpuUtilization",[point(END-p.STEP,17)])]),
            NS(data=[stream("CpuUtilization",[point(END-p.STEP,30)])]),
            NS(data=[]),
            type("Denied", (Exception,), {"status": 404})("SECRET " + RESOURCE),
            NS(data=[stream("DiskIopsWritten",[point(END-2*p.STEP,10),point(END-p.STEP,310)])]),
        ]
        with patch.object(p,"resolve_existing_host",return_value=(COMPARTMENT,RESOURCE)) as resolve:
            got=p.observe(sdk,{"region":"eu-frankfurt-1"},END+2*p.STEP)
        resolve.assert_called_once()
        self.assertEqual(client.summarize_metrics_data.call_count,5)
        for call, (metric,statistic,_) in zip(client.summarize_metrics_data.call_args_list,p.METRICS.values()):
            self.assertEqual(call.args[0],COMPARTMENT)
            query=call.args[1]
            self.assertEqual(query.query,f'{metric}[5m]{{resourceId = "{RESOURCE}"}}.{statistic}()')
            self.assertEqual(query.namespace,p.NAMESPACE)
            self.assertEqual(query.resolution,"5m")
            self.assertEqual(query.start_time,START)
            self.assertEqual(query.end_time,END)
            self.assertIn("retry_strategy",call.kwargs)
        encoded=json.dumps(got)
        for value in (RESOURCE,COMPARTMENT,"SECRET"):
            self.assertNotIn(value,encoded)
        self.assertFalse(got["production_admission"])
        self.assertEqual(got["windows"]["24h"]["disk_read_ops_per_second"]["status"],"not-authorized-or-not-found")
        self.assertEqual(got["windows"]["7d"]["load_peak_processes"]["status"],"missing")
        self.assertEqual(got["windows"]["24h"]["cpu_mean_pct"]["mean"],17)
        self.assertEqual(got["windows"]["24h"]["disk_write_ops_per_second"]["peak"],1)

    def test_unexpected_region_and_resource_block_before_query(self):
        sdk=Mock()
        with self.assertRaises(p.InvalidSeries):
            p.observe(sdk,{"region":"other"},END)
        with patch.object(p,"resolve_existing_host",return_value=(COMPARTMENT,'injection"')):
            with self.assertRaises(p.InvalidSeries):
                p.observe(sdk,{"region":"eu-frankfurt-1"},END)
        sdk.monitoring.MonitoringClient.assert_not_called()
