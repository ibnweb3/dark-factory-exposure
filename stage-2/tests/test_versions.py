import unittest

from versions import ECOSYSTEMS, parse_version as k


class VersionOrder(unittest.TestCase):
    def lt(self, eco, *texts):
        for a, b in zip(texts, texts[1:]):
            self.assertLess(k(eco, a), k(eco, b), (eco, a, b))

    def test_plain(self):
        self.lt("plain", "0.0.0", "1.9.0", "1.10.0", "999999999.0.0")

    def test_wren(self):
        self.lt("wren", "1.4.0-alpha", "1.4.0-beta", "1.4.0-rc", "1.4.0-rc.1", "1.4.0-1", "1.4.0-2",
                "1.4.0-10", "1.4.0")
        self.lt("wren", "1.4.0-1", "1.4.0-1.a")
        self.assertEqual(k("wren", "1.4.0+a"), k("wren", "1.4.0+b.c"))
        self.assertEqual(k("wren", "1.4.0-rc.2"), k("wren", "1.4.0-rc.2+exp.7"))

    def test_heron(self):
        self.lt("heron", "2.0.dev1", "2.0a1", "2.0a2", "2.0b1", "2.0rc1", "2.0", "2.0.post1", "2.0.1", "1!0.1")
        self.assertEqual(k("heron", "2.0"), k("heron", "2.0.0"))
        self.assertEqual(k("heron", "0!1"), k("heron", "1.0.0.0.0"))

    def test_crane(self):
        self.lt("crane", "1.0~rc1", "1.0~rc1-1", "1.0", "1.0-1", "1.0a", "1.0.", "1.0.1", "1.0+", "1.10", "1:0.1")
        self.lt("crane", "1.0~", "1.0~a", "1.0")
        self.assertEqual(k("crane", "1.2"), k("crane", "1.2-0"))
        self.assertEqual(k("crane", "01"), k("crane", "1"))
        self.lt("crane", "1.2-3", "2:0.9~rc1-1")

    def test_invalid(self):
        bad = {"plain": ["1.2", "01.0.0", "1.0.0.0", "", "1.0.0 ", "1000000000.0.0", "v1.0.0"],
               "wren": ["1.0.0-01", "1.0.0-", "1.0", "1.0.0-a..b", "1.0.0+", "1.0.0-a_b"],
               "heron": ["1.2.3.4.5.6", "2.0c1", "2.0.post", "a", "1!", "2.0rc1.dev1"],
               "crane": ["a1", "1-", "1-2-3", "1:", "1234567890", "1_0", "x:1.0"]}
        for eco, texts in bad.items():
            for t in texts:
                with self.assertRaises(ValueError, msg=(eco, t)):
                    k(eco, t)
        with self.assertRaises(ValueError):
            k("plain", "1.0." + "0" * 70)
        with self.assertRaises(ValueError):
            k("plain", 5)
        with self.assertRaises(ValueError):
            k("other", "1.0.0")

    def test_trailing_newline_and_hashable(self):
        for eco, text in (("plain", "1.0.0"), ("wren", "1.0.0-rc.1"), ("heron", "2.0rc1"), ("crane", "1:2.0~rc1-1")):
            hash(k(eco, text))
            with self.assertRaises(ValueError):
                k(eco, text + chr(10))

    def test_ecosystems(self):
        self.assertEqual(ECOSYSTEMS, ("plain", "wren", "heron", "crane"))


if __name__ == "__main__":
    unittest.main()
