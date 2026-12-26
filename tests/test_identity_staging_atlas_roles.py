import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from identity_staging_atlas_roles import lifecycle_payloads, payloads

class AtlasRoleTests(unittest.TestCase):
    def test_scoped_roles_have_no_wildcards_or_inherited_privileges(self):
        roles = payloads()
        self.assertEqual(len(roles), 4)
        self.assertEqual(len({r['roleName'] for r in roles}), 4)
        expected_collections = {'pending_accounts', 'sessions', 'staging_cka_tokens', 'staging_application_access_history', 'admin_inventory_audit'}
        seen = set()
        for role in roles:
            self.assertEqual(role['inheritedRoles'], [])
            for action in role['actions']:
                self.assertIn(action['action'], {'FIND', 'INSERT', 'UPDATE', 'REMOVE', 'CREATE_INDEX', 'LIST_INDEXES'})
                for resource in action['resources']:
                    self.assertEqual(resource['db'], 'shadowops_identity_staging')
                    self.assertIn(resource['collection'], expected_collections)
                    seen.add(resource['collection'])
        self.assertEqual(seen, expected_collections)
        backup = next(r for r in roles if r['roleName'].endswith('_backup'))
        self.assertEqual([a['action'] for a in backup['actions']], ['FIND'])
        self.assertEqual({r['collection'] for r in backup['actions'][0]['resources']}, expected_collections)
        restore = next(r for r in roles if r['roleName'].endswith('_restore'))
        actions = {a['action']: {r['collection'] for r in a['resources']} for a in restore['actions']}
        self.assertEqual(actions, {'FIND': expected_collections, 'INSERT': {'pending_accounts', 'admin_inventory_audit', 'staging_application_access_history'}})

    def test_lifecycle_v3_roles_are_separate_and_exact(self):
        def permissions(role):
            self.assertEqual(role['inheritedRoles'], [])
            return {(r['db'], r['collection'], a['action'])
                    for a in role['actions'] for r in a['resources']}
        def resources(values):
            return {('shadowops_identity_staging', collection, action)
                    for collection, actions in values.items() for action in actions}
        v2 = {r['roleName']: permissions(r) for r in payloads()}
        v3 = {r['roleName']: permissions(r) for r in lifecycle_payloads()}
        self.assertFalse(set(v2) & set(v3))
        self.assertEqual(len(v3), 4)
        journal = 'admin_native_stepup_journal'
        self.assertEqual(v3['shadowops_identity_staging_lifecycle_writer'], resources({
            'pending_accounts': ('UPDATE',), 'sessions': ('UPDATE', 'REMOVE'),
            'staging_cka_tokens': ('UPDATE',), journal: ('INSERT', 'LIST_INDEXES'),
        }))
        self.assertEqual(v3['shadowops_identity_staging_lifecycle_schema'], resources({
            journal: ('CREATE_INDEX', 'LIST_INDEXES'),
        }))
        self.assertEqual(v3['shadowops_identity_staging_backup_v3'],
                         v2['shadowops_identity_staging_backup'] | resources({journal: ('FIND',)}))
        self.assertEqual(v3['shadowops_identity_staging_restore_v3'],
                         v2['shadowops_identity_staging_restore'] | resources({journal: ('FIND', 'INSERT')}))
        self.assertTrue(all(journal != collection for privileges in v2.values()
                            for _, collection, _ in privileges))
