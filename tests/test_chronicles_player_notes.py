import hashlib,json,tempfile,unittest,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import chronicles_player_notes as app
SHA='a'*40
class Notes(unittest.TestCase):
 def test_optional_exact_source_and_live_receipt(self):
  for fault in (None,'legacy','wrong-sha','hash','missing','oversize','receipt','live'):
   with self.subTest(fault=fault),tempfile.TemporaryDirectory() as t:
    root=Path(t);raw=json.dumps({'schema':1,'source_sha':SHA,'entries':[{'id':'one','kind':'new','text':'Novedad'}]}).encode()
    if fault=='wrong-sha':raw=raw.replace(SHA.encode(),b'b'*40)
    if fault=='oversize':raw=b'x'*4097
    manifest={'build':SHA}
    if fault!='legacy':manifest['player_notes']={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
    if fault=='hash':manifest['player_notes']['sha256']='f'*64
    if fault=='receipt':del manifest['player_notes']
    (root/'release.json').write_text(json.dumps(manifest))
    if fault not in ('legacy','missing'):(root/'release-notes.json').write_bytes(raw)
    published=root/'published.json'; live=dict(manifest)
    if fault=='live':live.pop('player_notes')
    published.write_text(json.dumps(live))
    if fault in (None,'legacy'):self.assertEqual(app.verify_manifest(root,SHA,published),manifest.get('player_notes'))
    else:
     with self.assertRaises(ValueError):app.verify_manifest(root,SHA,published)
if __name__=='__main__':unittest.main()
