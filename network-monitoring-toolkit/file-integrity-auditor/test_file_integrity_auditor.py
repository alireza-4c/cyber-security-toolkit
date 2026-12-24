import json, tempfile, unittest
from pathlib import Path
from file_integrity_auditor import write_baseline, verify

class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / 'root'; self.root.mkdir()
        (self.root / 'a.txt').write_text('alpha')
        (self.root / 'nested').mkdir(); (self.root / 'nested' / 'b').write_text('beta')
        self.base = Path(self.tmp.name) / 'baseline.json'; write_baseline(self.root, self.base)
    def tearDown(self): self.tmp.cleanup()
    def test_clean_tree(self): self.assertEqual(verify(self.root, self.base)['modified'], [])
    def test_modified_file(self):
        (self.root / 'a.txt').write_text('changed')
        self.assertEqual(verify(self.root, self.base)['modified'], ['a.txt'])
    def test_added_file(self):
        (self.root / 'new').write_text('new')
        self.assertEqual(verify(self.root, self.base)['added'], ['new'])
    def test_missing_file(self):
        (self.root / 'a.txt').unlink()
        self.assertEqual(verify(self.root, self.base)['missing'], ['a.txt'])
    def test_symlink_not_followed(self):
        target = Path(self.tmp.name) / 'outside'; target.write_text('secret')
        (self.root / 'link').symlink_to(target)
        self.assertNotIn('link', verify(self.root, self.base)['added'])
    def test_rejects_traversal_baseline(self):
        self.base.write_text(json.dumps({'format':1,'algorithm':'sha256','files':{'../outside':{'sha256':'0'}}}))
        with self.assertRaises(ValueError): verify(self.root, self.base)

if __name__ == '__main__': unittest.main()
