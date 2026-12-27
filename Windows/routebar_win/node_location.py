"""Best-effort geography from public display names, never hosts or IP lookups."""
from dataclasses import dataclass
from functools import lru_cache
import re
import unicodedata

from PySide6.QtCore import QLocale


@dataclass(frozen=True)
class Location:
    country: str = "未知国家"
    city: str = "未知城市"
    code: str = ""


# Localized short labels shared with the country picker. QLocale supplies
# English names, but nativeTerritoryName() uses each locale's own language.
_COUNTRIES = {entry[:2]: entry[2:] for entry in """
AD安道尔 AE阿联酋 AF阿富汗 AG安提瓜和巴布达 AI安圭拉 AL阿尔巴尼亚 AM亚美尼亚 AO安哥拉
AQ南极洲 AR阿根廷 AS美属萨摩亚 AT奥地利 AU澳大利亚 AW阿鲁巴 AX奥兰群岛 AZ阿塞拜疆
BA波黑 BB巴巴多斯 BD孟加拉国 BE比利时 BF布基纳法索 BG保加利亚 BH巴林 BI布隆迪
BJ贝宁 BL圣巴泰勒米 BM百慕大 BN文莱 BO玻利维亚 BQ荷属加勒比区 BR巴西 BS巴哈马
BT不丹 BV布韦岛 BW博茨瓦纳 BY白俄罗斯 BZ伯利兹
CA加拿大 CC科科斯群岛 CD刚果（金） CF中非共和国 CG刚果（布） CH瑞士 CI科特迪瓦 CK库克群岛
CL智利 CM喀麦隆 CN中国 CO哥伦比亚 CR哥斯达黎加 CU古巴 CV佛得角 CW库拉索 CX圣诞岛
CY塞浦路斯 CZ捷克 DE德国 DJ吉布提 DK丹麦 DM多米尼克 DO多米尼加 DZ阿尔及利亚
EC厄瓜多尔 EE爱沙尼亚 EG埃及 EH西撒哈拉 ER厄立特里亚 ES西班牙 ET埃塞俄比亚
FI芬兰 FJ斐济 FK福克兰群岛 FM密克罗尼西亚 FO法罗群岛 FR法国
GA加蓬 GB英国 GD格林纳达 GE格鲁吉亚 GF法属圭亚那 GG根西岛 GH加纳 GI直布罗陀 GL格陵兰
GM冈比亚 GN几内亚 GP瓜德罗普 GQ赤道几内亚 GR希腊 GS南乔治亚和南桑威奇群岛
GT危地马拉 GU关岛 GW几内亚比绍 GY圭亚那
HK中国香港 HM赫德岛和麦克唐纳群岛 HN洪都拉斯 HR克罗地亚 HT海地 HU匈牙利
ID印度尼西亚 IE爱尔兰 IL以色列 IM马恩岛 IN印度 IO英属印度洋领地 IQ伊拉克 IR伊朗
IS冰岛 IT意大利 JE泽西岛 JM牙买加 JO约旦 JP日本
KE肯尼亚 KG吉尔吉斯斯坦 KH柬埔寨 KI基里巴斯 KM科摩罗 KN圣基茨和尼维斯 KP朝鲜 KR韩国
KW科威特 KY开曼群岛 KZ哈萨克斯坦 LA老挝 LB黎巴嫩 LC圣卢西亚 LI列支敦士登
LK斯里兰卡 LR利比里亚 LS莱索托 LT立陶宛 LU卢森堡 LV拉脱维亚 LY利比亚
MA摩洛哥 MC摩纳哥 MD摩尔多瓦 ME黑山 MF法属圣马丁 MG马达加斯加 MH马绍尔群岛
MK北马其顿 ML马里 MM缅甸 MN蒙古 MO中国澳门 MP北马里亚纳群岛 MQ马提尼克 MR毛里塔尼亚
MS蒙特塞拉特 MT马耳他 MU毛里求斯 MV马尔代夫 MW马拉维 MX墨西哥 MY马来西亚 MZ莫桑比克
NA纳米比亚 NC新喀里多尼亚 NE尼日尔 NF诺福克岛 NG尼日利亚 NI尼加拉瓜 NL荷兰 NO挪威
NP尼泊尔 NR瑙鲁 NU纽埃 NZ新西兰 OM阿曼 PA巴拿马 PE秘鲁 PF法属波利尼西亚
PG巴布亚新几内亚 PH菲律宾 PK巴基斯坦 PL波兰 PM圣皮埃尔和密克隆群岛 PN皮特凯恩群岛
PR波多黎各 PS巴勒斯坦 PT葡萄牙 PW帕劳 PY巴拉圭 QA卡塔尔 RE留尼汪 RO罗马尼亚
RS塞尔维亚 RU俄罗斯 RW卢旺达
SA沙特阿拉伯 SB所罗门群岛 SC塞舌尔 SD苏丹 SE瑞典 SG新加坡 SH圣赫勒拿 SI斯洛文尼亚
SJ斯瓦尔巴和扬马延 SK斯洛伐克 SL塞拉利昂 SM圣马力诺 SN塞内加尔 SO索马里 SR苏里南
SS南苏丹 ST圣多美和普林西比 SV萨尔瓦多 SX荷属圣马丁 SY叙利亚 SZ斯威士兰
TC特克斯和凯科斯群岛 TD乍得 TF法属南部领地 TG多哥 TH泰国 TJ塔吉克斯坦 TK托克劳
TL东帝汶 TM土库曼斯坦 TN突尼斯 TO汤加 TR土耳其 TT特立尼达和多巴哥 TV图瓦卢 TW中国台湾
TZ坦桑尼亚 UA乌克兰 UG乌干达 UM美国本土外小岛屿 US美国 UY乌拉圭 UZ乌兹别克斯坦
VA梵蒂冈 VC圣文森特和格林纳丁斯 VE委内瑞拉 VG英属维尔京群岛 VI美属维尔京群岛
VN越南 VU瓦努阿图 WF瓦利斯和富图纳 WS萨摩亚 YE也门 YT马约特 ZA南非 ZM赞比亚 ZW津巴布韦
""".split()}


def countries() -> dict[str, str]:
    return _COUNTRIES.copy()


# Code, city, then alternate spellings and common labels in subscriptions.
# Multi-word names use "_" so the table stays readable.
_CITIES = """
JP 东京 東京 Tokyo TYO NRT HND
JP 大阪 Osaka KIX
JP 京都 Kyoto
JP 横滨 橫濱 Yokohama
JP 名古屋 Nagoya NGO
JP 福冈 福岡 Fukuoka FUK
JP 札幌 Sapporo CTS
JP 埼玉 Saitama
JP 神户 神戶 Kobe
JP 冲绳 沖繩 沖縄 Okinawa
KR 首尔 首爾 汉城 Seoul ICN SEL
KR 釜山 Busan PUS
KR 仁川 Incheon
TW 台北 臺北 Taipei TPE
TW 新北 New_Taipei
TW 台中 臺中 Taichung
TW 高雄 Kaohsiung KHH
TW 台南 臺南 Tainan
TW 桃园 桃園 Taoyuan
TW 新竹 Hsinchu
CN 北京 Beijing PEK
CN 上海 Shanghai PVG
CN 广州 廣州 Guangzhou CAN
CN 深圳 Shenzhen SZX
CN 杭州 Hangzhou HGH
CN 南京 Nanjing NKG
CN 天津 Tianjin
CN 成都 Chengdu CTU
CN 重庆 重慶 Chongqing
CN 武汉 武漢 Wuhan
CN 西安 Xian
CN 青岛 青島 Qingdao
CN 厦门 廈門 Xiamen
MY 吉隆坡 Kuala_Lumpur KUL
MY 槟城 檳城 Penang
MY 柔佛新山 Johor_Bahru
TH 曼谷 Bangkok BKK
TH 清迈 清邁 Chiang_Mai
VN 河内 河內 Hanoi HAN
VN 胡志明市 胡志明 西贡 Ho_Chi_Minh_City Ho_Chi_Minh Saigon SGN
VN 岘港 Da_Nang
ID 雅加达 雅加達 Jakarta CGK
ID 泗水 Surabaya
PH 马尼拉 馬尼拉 Manila MNL
KH 金边 金邊 Phnom_Penh
IN 孟买 孟買 Mumbai Bombay BOM
IN 新德里 New_Delhi
IN 德里 Delhi DEL
IN 班加罗尔 Bengaluru Bangalore BLR
IN 金奈 Chennai MAA
IN 海得拉巴 Hyderabad HYD
BD 达卡 Dhaka DAC
PK 卡拉奇 Karachi KHI
NP 加德满都 Kathmandu KTM
KZ 阿拉木图 Almaty ALA
MN 乌兰巴托 Ulaanbaatar
AE 迪拜 杜拜 Dubai DXB
AE 阿布扎比 Abu_Dhabi AUH
IL 特拉维夫 Tel_Aviv TLV
SA 利雅得 Riyadh RUH
QA 多哈 Doha DOH
TR 伊斯坦布尔 伊斯坦堡 Istanbul IST
TR 安卡拉 Ankara
US 洛杉矶 洛杉磯 Los_Angeles LAX
US 西雅图 西雅圖 Seattle SEA
US 旧金山 舊金山 三藩市 San_Francisco SFO
US 圣何塞 聖荷西 圣荷西 San_Jose SJC
US 圣迭戈 聖地牙哥 San_Diego
US 弗里蒙特 Fremont
US 纽约 紐約 New_York_City New_York NYC JFK
US 华盛顿 華盛頓 Washington_DC Washington
US 阿什本 Ashburn
US 芝加哥 Chicago ORD
US 达拉斯 達拉斯 Dallas DFW
US 拉斯维加斯 Las_Vegas LAS
US 菲尼克斯 凤凰城 Phoenix PHX
US 迈阿密 Miami MIA
US 波特兰 Portland PDX
US 波士顿 Boston BOS
US 亚特兰大 Atlanta ATL
US 休斯敦 休斯顿 Houston IAH
US 丹佛 Denver DEN
US 盐湖城 Salt_Lake_City SLC
US 布法罗 水牛城 Buffalo
US 纽瓦克 Newark EWR
US 檀香山 火奴鲁鲁 Honolulu HNL
CA 多伦多 多倫多 Toronto YYZ
CA 温哥华 溫哥華 Vancouver YVR
CA 蒙特利尔 蒙特婁 Montreal YUL
CA 渥太华 Ottawa YOW
CA 卡尔加里 Calgary YYC
MX 墨西哥城 Mexico_City MEX
BR 圣保罗 聖保羅 Sao_Paulo GRU
BR 里约热内卢 Rio_de_Janeiro GIG
AR 布宜诺斯艾利斯 Buenos_Aires EZE
CL 圣地亚哥 Santiago SCL
CO 波哥大 Bogota BOG
PE 利马 Lima LIM
GB 伦敦 倫敦 London LON LHR
GB 曼彻斯特 曼徹斯特 Manchester
GB 伯明翰 Birmingham
GB 爱丁堡 Edinburgh
DE 法兰克福 法蘭克福 Frankfurt FRA
DE 柏林 Berlin BER
DE 慕尼黑 Munich Munchen MUC
DE 杜塞尔多夫 Dusseldorf DUS
DE 纽伦堡 Nuremberg Nurnberg NUE
DE 汉堡 Hamburg HAM
FR 巴黎 Paris CDG
FR 马赛 Marseille MRS
FR 里昂 Lyon LYS
NL 阿姆斯特丹 阿姆斯特達姆 Amsterdam AMS
NL 鹿特丹 Rotterdam
IE 都柏林 Dublin DUB
ES 马德里 馬德里 Madrid MAD
ES 巴塞罗那 Barcelona BCN
PT 里斯本 Lisbon Lisboa LIS
IT 米兰 米蘭 Milan Milano MXP
IT 罗马 羅馬 Rome Roma FCO
CH 苏黎世 蘇黎世 Zurich ZRH
CH 日内瓦 Geneva GVA
AT 维也纳 維也納 Vienna Wien VIE
BE 布鲁塞尔 Brussels BRU
PL 华沙 華沙 Warsaw Warszawa WAW
CZ 布拉格 Prague Praha PRG
DK 哥本哈根 Copenhagen CPH
SE 斯德哥尔摩 Stockholm ARN
FI 赫尔辛基 赫爾辛基 Helsinki HEL
NO 奥斯陆 Oslo OSL
IS 雷克雅未克 Reykjavik KEF
RO 布加勒斯特 Bucharest OTP
HU 布达佩斯 Budapest BUD
BG 索非亚 索菲亚 Sofia
GR 雅典 Athens ATH
UA 基辅 基輔 Kyiv Kiev
RU 莫斯科 Moscow MOW SVO
RU 圣彼得堡 Saint_Petersburg St_Petersburg LED
RU 符拉迪沃斯托克 海参崴 海參崴 Vladivostok VVO
RU 哈巴罗夫斯克 伯力 Khabarovsk KHV
RU 新西伯利亚 Novosibirsk OVB
AU 悉尼 雪梨 Sydney SYD
AU 墨尔本 墨爾本 Melbourne MEL
AU 珀斯 Perth PER
AU 布里斯班 Brisbane BNE
NZ 奥克兰 奧克蘭 Auckland AKL
ZA 约翰内斯堡 约堡 Johannesburg JNB
ZA 开普敦 Cape_Town CPT
EG 开罗 Cairo CAI
KE 内罗毕 Nairobi NBO
NG 拉各斯 Lagos LOS
"""


_ALIASES = {
    "CN": "中国大陆 中國 中國大陸 大陆 Mainland_China",
    "HK": "香港 中國香港 Hong_Kong China_Hong_Kong Hong_Kong_China HKG",
    "MO": "澳门 澳門 中國澳門 Macau Macao China_Macau China_Macao Macau_China Macao_China MFM",
    "TW": "台湾 台灣 臺灣 中國台灣 中國臺灣 Taiwan Taiwan_China China_Taiwan TWN",
    "SG": "狮城 獅城 SGP SIN",
    "JP": "日本国 JPN", "KR": "韓國 南韩 South_Korea Korea KOR",
    "US": "美國 美利坚合众国 美国西部 美国东部 美西 美东 美東 USA United_States_of_America",
    "GB": "英國 英格兰 英格蘭 UK England Britain Great_Britain GBR",
    "AU": "澳洲 澳大利亞 AUS", "NZ": "紐西蘭", "ID": "印尼",
    "PH": "菲律賓", "MY": "馬來西亞 大马 大馬", "TH": "泰國",
    "AE": "阿拉伯联合酋长国 UAE", "SA": "沙特", "TR": "Turkey",
    "RU": "俄羅斯 俄国 Russian_Federation RUS", "DE": "德國 Deutschland DEU",
    "FR": "法國", "NL": "荷蘭 Holland NLD", "IT": "義大利",
    "BR": "Brasil", "CZ": "Czech_Republic",
}
_CITY_STATES = {"SG": "新加坡", "HK": "香港", "MO": "澳门"}
# Protocols, subscription tags and units also happen to be valid codes.
_SKIP_CODES = {"AI", "CF", "ID", "IO", "MS", "SS", "TV", "WS"}
_ROUTE = re.compile(r"[-=]+>|[→➜➝➡⇒⟶]|中[转轉][至到]?|[转轉]至|入口")
# These describe a carrier or network, not a second advertised destination.
_CARRIER = re.compile(
    r"中国(?:移动|电信|联通)|中國(?:移動|電信|聯通)|China\s*(?:Mobile|Telecom|Unicom)|CN2(?:GIA|GT)?", re.I
)
_FLAG = re.compile(r"[🇦-🇿]{2}")


def _normalize(text):
    text = unicodedata.normalize("NFKD", text)
    return re.sub(r"[^a-zA-Z0-9\u3400-\u9fff]+", " ", re.sub(r"[\u0300-\u036f]", "", text)).strip()


def _index():
    places, short = {}, {}

    def add(alias, code, city=""):
        key = _normalize(alias)
        if key.isascii() and len(key) <= 3:
            short[key.upper()] = (code, city)
        elif key:
            places[key.lower()] = (code, city)
            if " " in key:
                places[key.lower().replace(" ", "")] = (code, city)

    for code, label in _COUNTRIES.items():
        add(label, code)
        add(QLocale.territoryToString(QLocale.codeToTerritory(code)), code)
        for alias in _ALIASES.get(code, "").split():
            add(alias, code)
        if code not in _SKIP_CODES:
            add(code, code)
    for line in _CITIES.strip().splitlines():
        code, city, *aliases = line.split()
        for alias in [city, *aliases]:
            add(alias, code, city)

    # Longest first (新德里 before 德里, 印度尼西亚 before 印度).
    # Digits are valid separators in names such as Tokyo01 and HK2.
    words = sorted(places, key=len, reverse=True)
    latin = "|".join(re.escape(w) for w in words if w.isascii())
    han = "|".join(re.escape(w) for w in words if not w.isascii())
    return places, short, re.compile(r"(?<![a-z])(?:" + latin + r")(?![a-z])"), re.compile(han)


_PLACES, _CODES, _LATIN, _HAN = _index()


def _segment(text):
    strong, weak = set(), set()
    for flag in _FLAG.findall(text):
        code = "".join(chr(ord(ch) - ord("🇦") + ord("A")) for ch in flag)
        if code in _COUNTRIES:
            strong.add((code, ""))
    clean = _normalize(_CARRIER.sub(" ", text))
    for pattern in (_LATIN, _HAN):
        strong.update(_PLACES[m.group()] for m in pattern.finditer(clean.lower()))
    for m in re.finditer(r"[a-zA-Z]+", clean):
        token = m.group()
        if token == "GB" and clean[:m.start()].rstrip()[-1:].isdigit():
            continue
        if token in _CODES:
            weak.add(_CODES[token])
        elif token in ("hk", "sg", "jp", "tw", "uk", "kr", "cn", "au", "fr", "de", "ca", "nl") or (
            token == "us" and not clean[:m.start()].strip()
        ):
            weak.add(_CODES[token.upper()])
    codes = {code for code, _ in strong or weak}
    if codes == {"US", "LA"}:
        codes = {"US"}
    if len(codes) != 1:
        return Location()
    code = codes.pop()
    cities = {city for place, city in strong | weak if place == code and city}
    if code == "US" and "LA" in clean.split():
        cities.add("洛杉矶")
    city = cities.pop() if len(cities) == 1 else _CITY_STATES.get(code, "未知城市")
    return Location(_COUNTRIES[code], city, code)


@lru_cache(maxsize=8192)
def locate(name: str) -> Location:
    """Read advertised locations only. Never infer a capital from a country."""
    # Ignore the relay in "A → B" and "B via A", even if B is unknown.
    part = _ROUTE.split(name)[-1]
    part = re.split(r"(?i)(?<![a-z])via(?![a-z])|经由|經由", part)[0]
    segments = re.split(r"落地|出口", part)
    if len(segments) > 1:
        destination = _segment(segments[-1])
        if destination.code:
            return destination
    return _segment(part)
