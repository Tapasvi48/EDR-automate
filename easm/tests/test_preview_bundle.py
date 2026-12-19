from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from easm.scripts.check_preview_bundle import verify


class PreviewBundleTest(unittest.TestCase):
    def test_verified_package_and_stale_or_unexpected_scripts(self):
        revision = "a" * 40
        meta = f'<meta name="easm-preview-source" content="{revision}">'
        with TemporaryDirectory() as root:
            dist = Path(root) / "dist"
            (dist / "static").mkdir(parents=True)
            original = 'const tag = "</script>";  \n'
            (dist / "static/view.js").write_text(original)
            shell = Path(root) / "shell.html"
            bootstrap = '<script>\n  init();  \n  </script>'
            staged = bootstrap + '<script src="/static/view.js"></script>'
            shell.write_text(meta + staged)
            inline = '<script>\nconst tag = "<\\/script>";\n\n</script>'
            boot_inline = bootstrap.replace("init();  ", "init();")
            packed = meta + boot_inline + inline
            index = dist / "index.html"
            index.write_text(packed)
            self.assertEqual(verify(dist, shell, revision), sha256(index.read_bytes()).hexdigest())
            for broken in [
                packed.replace("const tag", "const stale"),
                packed.replace(revision, "b" * 40),
                packed + meta,
                packed + '<script>unexpected()</script>',
                packed.replace(inline, '<script src="/static/view.js"></script>'),
                meta + inline + boot_inline,
            ]:
                with self.subTest(broken=broken):
                    index.write_text(broken)
                    with self.assertRaises(ValueError):
                        verify(dist, shell, revision)
