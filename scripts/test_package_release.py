import importlib.util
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
        self.assertEqual(len(list(self.dest.iterdir())), 13)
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
    def test_invalid_tag(self):
        with self.assertRaises(ValueError):
            package_release.package(self.source, self.dest, "v2.2.0", "a" * 40)

if __name__ == "__main__":
    unittest.main()
