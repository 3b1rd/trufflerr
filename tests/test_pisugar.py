import importlib.util
import os
from pathlib import Path
import socket
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().parents[1] / "plugins/pisugar/main.py"
spec = importlib.util.spec_from_file_location("pisugar", path)
plugin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)


class PiSugarTest(unittest.TestCase):
    @patch.dict(os.environ, {"PISUGAR_3_VARIANT": ""})
    def test_models(self):
        for raw, label in [
            ("PiSugar 2 2-LEDs", "PiSugar 2"),
            ("PiSugar 2 4-LEDs", "PiSugar 2"),
            ("PiSugar 2 Pro", "PiSugar 2+"),
            ("PiSugar2 Plus", "PiSugar 2+"),
            ("PiSugar 3", "3 / 3+"),
            ("PiSugar 3 Plus", "PiSugar 3+"),
            ("PiSugar 3+", "PiSugar 3+"),
            ("PiSugar X", "Unknown"),
        ]:
            self.assertEqual(plugin.model_label(raw), label)
        os.environ["PISUGAR_3_VARIANT"] = "3+"
        self.assertEqual(plugin.model_label("PiSugar 3"), "PiSugar 3+")
        self.assertEqual(plugin.model_label("PiSugar 2"), "PiSugar 2")

    def test_level(self):
        for level in ["0", "76.5", "100", "-1", "101", "NaN", "inf", "error"]:
            with patch.object(plugin, "query", side_effect=[level, "PiSugar 2 Pro"]):
                result = plugin.read()
                self.assertEqual(result["ok"], level in ("0", "76.5", "100"))
                if result["ok"]:
                    self.assertEqual(result["items"][0]["detail"], level + "%")

    def test_no_service(self):
        with patch.object(plugin, "query", side_effect=OSError):
            self.assertFalse(plugin.read()["ok"])
        with patch.object(plugin, "query", side_effect=["44", OSError()]):
            self.assertEqual(plugin.read()["items"][1]["detail"], "Unknown")

    def test_loopback_fallback(self):
        with patch.object(socket, "socket") as factory:
            conn = factory.return_value.__enter__.return_value
            conn.connect.side_effect = [OSError(), None]
            stream = conn.makefile.return_value.__enter__.return_value
            stream.readline.side_effect = [b"button: single\n", b"battery: 66.5\n"]
            self.assertEqual(plugin.query("battery"), "66.5")
            conn.connect.assert_called_with(("127.0.0.1", 8423))
            conn.sendall.assert_called_once_with(b"get battery\n")


if __name__ == "__main__":
    unittest.main()
