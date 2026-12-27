"""Location labels are hints from sanitized names only, not network geolocation."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routebar_win.node_location import Location, countries, locate


class NodeLocationTests(unittest.TestCase):
    def test_all_country_names_and_flags_round_trip(self):
        labels = countries()
        self.assertEqual(len(labels), 249)
        for code, label in labels.items():
            with self.subTest(code=code):
                flag = "".join(chr(ord("🇦") + ord(c) - ord("A")) for c in code)
                self.assertEqual(locate(flag + " 02").code, code)
                self.assertEqual(locate(label).code, code)
        labels["JP"] = "edited"
        self.assertEqual(countries()["JP"], "日本")

    def test_advertised_cities_and_aliases(self):
        for text, code, city in (
            ("🇯🇵 日本 東京 01", "JP", "东京"),
            ("ｊｐ－Ｔｏｋｙｏ０２", "JP", "东京"),
            ("JP-Osaka-01", "JP", "大阪"),
            ("美國 Los-Angeles 2×", "US", "洛杉矶"),
            ("US-LA", "US", "洛杉矶"),
            ("US NewYork 02", "US", "纽约"),
            ("Seattle", "US", "西雅图"),
            ("DE FRA 03", "DE", "法兰克福"),
            ("瑞士 Zürich", "CH", "苏黎世"),
            ("BR São Paulo", "BR", "圣保罗"),
            ("英国 | London", "GB", "伦敦"),
            ("澳洲 SYD", "AU", "悉尼"),
            ("TW 臺北", "TW", "台北"),
            ("HK01", "HK", "香港"),
            ("中国移动 - 香港", "HK", "香港"),
            ("CN2 GIA | JP TYO", "JP", "东京"),
            ("China Telecom | New York", "US", "纽约"),
            ("China Macau", "MO", "澳门"),
            ("🇸🇬 SG-02", "SG", "新加坡"),
            ("印度尼西亚-雅加达", "ID", "雅加达"),
            ("🇮🇳 New Delhi", "IN", "新德里"),
            ("🇰🇷 KR 首爾", "KR", "首尔"),
        ):
            with self.subTest(text=text):
                self.assertEqual(locate(text), Location(countries()[code], city, code))

    def test_no_inferred_capital(self):
        self.assertEqual(locate("🇺🇸 美国 02"), Location("美国", "未知城市", "US"))
        self.assertEqual(locate("UK 01"), Location("英国", "未知城市", "GB"))
        self.assertEqual(locate("Canada"), Location("加拿大", "未知城市", "CA"))
        self.assertEqual(locate("东京 大阪"), Location("日本", "未知城市", "JP"))

    def test_transit_markers_and_conflicting_labels(self):
        for text in ("日本→香港→美国纽约", "香港中转 美国纽约落地 01",
                     "上海入口 纽约出口", "NYC via Hong Kong", "香港落地纽约"):
            with self.subTest(text=text):
                self.assertEqual(locate(text), Location("美国", "纽约", "US"))
        for text in ("🇨🇦 东京", "香港 → 未命名", "东京 大阪 美国", "🇺🇸🇯🇵", "HK-JP"):
            with self.subTest(text=text):
                self.assertEqual(locate(text), Location())

    def test_no_partial_words_protocols_or_invalid_flags(self):
        for text in ("", "节点 3", "🇿🇿", "🇦", "AUTO", "BUSINESS PLUS", "fast relay",
                     "SS WS TLS", "100GB 85MS", "contact us", "VLESS Reality", "SLACK",
                     "my link is in use", "shk01", "JPAN", "TOKYONODE"):
            with self.subTest(text=text):
                self.assertEqual(locate(text), Location())


if __name__ == "__main__":
    unittest.main()
