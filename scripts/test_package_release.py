import importlib.util
import json
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("package_release", pathlib.Path(__file__).with_name("package-release.py"))
package_release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package_release)

class PackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.source = self.root / "source"
        self.dest = self.root / "release"
        for group, names in package_release.GROUPS.items():
            directory = self.source / group
            directory.mkdir(parents=True)
            lines = []
            for name in names:
                p = directory / name
                p.write_bytes(("fixture:" + name).encode())
                lines.append(f"{package_release.sha256(p)}  {name}\n")
            (directory / "SHA256SUMS").write_text("".join(lines), encoding="ascii")

    def build(self):
        package_release.package(self.source, self.dest, "v2.2.0-rc.1", "a" * 40)

    def test_inventory(self):
        self.build()
        self.assertEqual(len(list(self.dest.iterdir())), sum(map(len,package_release.GROUPS.values()))+2)
        with self.assertRaises(ValueError):
            self.build()
    def test_tampered(self):
        (self.source / "artifacthog-windows/ArtifactHog.ps1").write_text("modified")
        with self.assertRaises(ValueError):
            self.build()
        self.assertFalse(self.dest.exists())
    def test_unexpected(self):
        (self.source / "artifacthog-windows/extra").write_text("extra")
        with self.assertRaises(ValueError):
            self.build()
    def test_checksum_traversal(self):
        sums = self.source / "artifacthog-windows/SHA256SUMS"
        sums.write_text("0" * 64 + "  ../ArtifactHog.ps1\n")
        with self.assertRaises(ValueError):
            self.build()
    def test_go_build_metadata(self):
        info = "binary: go1.26.1\n\tpath\tproject\n\tdep\texample/module\tv1.2.3\th1:hash\n"
        self.assertEqual(package_release.go_components(info), [("Go standard library and runtime", "go1.26.1"), ("example/module", "v1.2.3")])
        with self.assertRaises(ValueError):
            package_release.go_components(info + "\t=>\tlocal\n")
    def stable_records(self):
        for target in ("windows-amd64", "linux-amd64"):
            group=self.source/f"artifacthog-desktop-{target}"
            host="Windows" if target.startswith("windows") else "Linux"
            name=f"artifacthog-desktop-{target}"+(".exe" if host=="Windows" else "")
            records={
                f"validation-{target}.json":{"schema":"artifacthog.validation/1","suite":"3.16.0","source_commit":"a"*40,"host":host,"scenarios":[{"status":"pass"}]*5+[{"status":"pass","frozen_evtx_checked":host=="Windows","linux_replay_checked":True,"artifact_catalog_checked":True,"ai_export_checked":True,"enterprise_bundle_checked":True,"native_windows_checked":True,"chronoforge_bridge_checked":True,"ai_review_checked":True,"registry_corpus_checked":True,"additional_corroboration_checked":True,"evidence_quality_checked":True,"adaptive_ir_checked":True,"multihost_checked":True,"chronoforge_advanced_checked":True,"governance_checked":True,"lnk_header_checked":True,"binary_sha256":package_release.sha256(group/name)}]},
                f"desktop-dependencies-{target}.json":{"schema":"artifacthog.desktop-build/1","suite":"3.16.0","source_commit":"a"*40,"target":target,"binary_sha256":package_release.sha256(group/name)}
            }
            for file,data in records.items(): (group/file).write_text(json.dumps(data))
            (group/"SHA256SUMS").write_text("".join(f"{package_release.sha256(p)}  {p.name}\n" for p in sorted(group.iterdir()) if p.name!="SHA256SUMS"))
    def test_stable_requires_bound_native_validation(self):
        self.stable_records()
        package_release.package(self.source,self.dest,"v3.16.0","a"*40)
        self.assertTrue((self.dest/"artifacthog-desktop-windows-amd64.exe").is_file())
    def test_stable_rejects_missing_multihost_validation(self):
        self.stable_records()
        group=self.source/"artifacthog-desktop-linux-amd64"
        path=group/"validation-linux-amd64.json"
        data=json.loads(path.read_text());data["scenarios"][-1].pop("multihost_checked")
        path.write_text(json.dumps(data))
        (group/"SHA256SUMS").write_text("".join(f"{package_release.sha256(p)}  {p.name}\n" for p in sorted(group.iterdir()) if p.name!="SHA256SUMS"))
        with self.assertRaises(ValueError):
            package_release.package(self.source,self.dest,"v3.16.0","a"*40)
        self.assertFalse(self.dest.exists())
    def test_stable_rejects_missing_chronoforge_advanced_validation(self):
        self.stable_records()
        group=self.source/"artifacthog-desktop-linux-amd64"
        path=group/"validation-linux-amd64.json"
        data=json.loads(path.read_text());data["scenarios"][-1].pop("chronoforge_advanced_checked")
        path.write_text(json.dumps(data))
        (group/"SHA256SUMS").write_text("".join(f"{package_release.sha256(p)}  {p.name}\n" for p in sorted(group.iterdir()) if p.name!="SHA256SUMS"))
        with self.assertRaises(ValueError):
            package_release.package(self.source,self.dest,"v3.16.0","a"*40)
        self.assertFalse(self.dest.exists())
    def test_stable_rejects_missing_governance_validation(self):
        self.stable_records()
        group=self.source/"artifacthog-desktop-linux-amd64"
        path=group/"validation-linux-amd64.json"
        data=json.loads(path.read_text());data["scenarios"][-1].pop("governance_checked")
        path.write_text(json.dumps(data))
        (group/"SHA256SUMS").write_text("".join(f"{package_release.sha256(p)}  {p.name}\n" for p in sorted(group.iterdir()) if p.name!="SHA256SUMS"))
        with self.assertRaises(ValueError):
            package_release.package(self.source,self.dest,"v3.16.0","a"*40)
        self.assertFalse(self.dest.exists())
    def test_stable_rejects_wrong_commit(self):
        self.stable_records()
        with self.assertRaises(ValueError):
            package_release.package(self.source,self.dest,"v3.16.0","b"*40)
        self.assertFalse(self.dest.exists())
    def test_invalid_tag(self):
        with self.assertRaises(ValueError):
            package_release.package(self.source, self.dest, "v2.2", "a" * 40)

if __name__ == "__main__":
    unittest.main()
