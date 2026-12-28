"""Static staging A1 queue policy; no provider credentials or API access."""
from pathlib import Path
import re
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
GROUP="shadowops-oci-host-operations"
# These exact pre-existing exceptions are not silently migrated. Chronicles
# API shares staging AND production; CKA lab/retirement are out of scope.
EXCEPTIONS={
    "chronicles-api-staging.yml":2,
    "cka-account-staging.yml":1,
    "cka-lab-staging.yml":2,
    "cka-retire.yml":1,
}
MATCH=re.compile(r"^( +)group:\s*['\"]?"+GROUP+r"['\"]?\s*(?:#.*)?$",re.IGNORECASE)


def inventory(directory):
    entries=[]
    for path in sorted(directory.iterdir()):
        if path.suffix not in (".yml",".yaml"):continue
        lines=path.read_text().splitlines()
        for idx,line in enumerate(lines):
            match=MATCH.fullmatch(line)
            if not match:continue
            indent=len(match[1]);body=[]
            for later in lines[idx+1:]:
                if not later.strip() or later.lstrip().startswith("#"):continue
                if len(later)-len(later.lstrip())<indent:break
                if len(later)-len(later.lstrip())==indent:body.append(later.strip())
            cancel=[v for v in body if v.startswith("cancel-in-progress:")]
            queue=[v for v in body if v.startswith("queue:")]
            if cancel!=["cancel-in-progress: false"]:
                raise ValueError(f"{path.name}:{idx+1}: A1 queue must never cancel active operations")
            if queue not in ([],["queue: single"],["queue: max"]):
                raise ValueError(f"{path.name}:{idx+1}: unexpected A1 queue policy")
            entries.append((path.name,idx+1,"max" if queue==["queue: max"] else "single"))
    return entries


def verify(entries,exceptions=EXCEPTIONS):
    residual={}
    for name,line,mode in entries:
        if mode=="single":
            residual[name]=residual.get(name,0)+1
            if name not in exceptions:
                raise ValueError(f"{name}:{line}: staging A1 queue would evict pending operations")
    if residual!=exceptions:
        raise ValueError("review explicit mixed-production/CKA queue exceptions")
    return len(entries)-sum(residual.values()),sum(residual.values())


class QueueTests(unittest.TestCase):
    def test_real_workflow_inventory(self):
        rows=inventory(ROOT/".github/workflows")
        protected,remaining=verify(rows)
        self.assertGreaterEqual(protected,32)
        self.assertEqual(remaining,6)
    def test_new_staging_member_cannot_silently_replace_pending_jobs(self):
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/"new-staging.yml"
            path.write_text("jobs:\n  deploy:\n    concurrency:\n      group: "+GROUP+"\n      cancel-in-progress: false\n")
            with self.assertRaises(ValueError):verify(inventory(path.parent),exceptions={})
            path.write_text(path.read_text()+"      queue: max\n")
            self.assertEqual(verify(inventory(path.parent),exceptions={}),(1,0))
            path.write_text(path.read_text().replace("cancel-in-progress: false","cancel-in-progress: true"))
            with self.assertRaises(ValueError):inventory(path.parent)
    def test_known_exception_change_needs_review(self):
        with self.assertRaises(ValueError):verify([],exceptions={"mixed.yml":1})

if __name__=="__main__":unittest.main()
