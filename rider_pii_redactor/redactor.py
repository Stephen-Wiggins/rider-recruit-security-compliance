from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

EntityLabel = Literal["姓名", "手机号", "身份证号", "银行卡号", "详细地址"]

# Common Chinese single-character surnames (Top ~300 covering >99% of population)
SINGLE_SURNAMES: set[str] = set(
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾萧田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤"
    "常康易乔赖文樊兰殷施洪翟安颜倪严牛温芦季俞章鲁葛伍申尤毕聂丛焦向柳邢路岳齐沿梅莫庄辛管祝左涂谷祁时舒耿牟卜肖詹关苗凌费纪靳童欧甄裴储卫查屈鲍位覃霍翁隋植甘景薄单包司柏宁柯阮桂闵欧阳"
    "解强柴华车冉房边辜吉饶刁瞿戚丘古米池滕晋苑邬臧畅宫来嵺苟全褚廉简娄盖符奚木穆党燕郎邸冀谈姬屠连郜晏静郁缪蓝"
)

COMPOUND_SURNAMES: tuple[str, ...] = (
    "欧阳", "太史", "端木", "上官", "司马", "东方", "独孤", "南宫",
    "万俟", "闻人", "夏侯", "诸葛", "尉迟", "公羊", "赫连", "澹台",
    "皇甫", "宗政", "濮阳", "公冶", "太叔", "申屠", "公孙", "慕容",
    "仲孙", "钟离", "长孙", "宇文", "司徒", "鲜于", "司空", "闾丘",
    "子车", "亓官", "司寇", "巫马", "公西", "颛孙", "壤驷", "公良",
    "漆雕", "乐正", "宰父", "谷梁", "拓跋", "夹谷", "轩辕", "令狐",
    "段干", "百里", "呼延", "东郭", "南门", "羊舌", "微生", "公户",
)

# Words that must never be extracted as Chinese personal names
NAME_STOPWORDS: set[str] = {
    "骑手", "站长", "专员", "客服", "经理", "主管", "老师", "师傅", "先生", "女士", "小姐", "同志",
    "本人", "自己", "我们", "你们", "他们", "大家", "求职", "应聘", "报名", "面试", "入职", "工作",
    "全职", "兼职", "外卖", "配送", "站点", "附近", "城区", "市区", "街道", "小区", "公寓", "大厦",
    "电话", "手机", "号码", "联系", "微信", "银行", "身份", "健康", "电车", "电动车", "薪资", "工资",
    "补贴", "奖励", "单价", "保底", "时间", "明天", "今天", "后天", "上午", "下午", "晚上", "周末",
    "现在", "目前", "之前", "以前", "以后", "已经", "没有", "可以", "需要", "想要", "希望", "请问",
    "咨询", "了解", "确认", "同意", "拒绝", "撤回", "删除", "修改", "查看", "下载", "人工", "转接",
    "问题", "政策", "条件", "要求", "经验", "学生", "兼职生", "毕业生", "快递", "物流", "平台",
    "北京", "上海", "广州", "深圳", "杭州", "成都", "武汉", "南京", "重庆", "西安", "苏州", "天津",
    "朝阳", "海淀", "浦东", "天河", "南山", "西湖", "武侯", "江汉", "高新", "丰台", "徐汇", "福田",
    "但是", "因为", "所以", "如果", "虽然", "不过", "还有", "另外", "主要", "大概", "应该", "可能",
}

NON_NAME_TAIL_CHARS: set[str] = set("的了在是有和与或就都也很还到去来把被让给对向从跟为于着过啊呢吗吧呀哦哈")

# Fullwidth to ASCII digit/symbol translation
_FULLWIDTH_TRANS = str.maketrans(
    "０１２３４５６７８９－—–（）＋Ｘｘ　",
    "0123456789---()+Xx ",
)


def _normalize_for_numeric(text: str) -> str:
    return text.translate(_FULLWIDTH_TRANS)


def _is_valid_id_card_18(code: str) -> bool:
    code = code.upper()
    if not re.fullmatch(r"[1-8]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dX]", code):
        return False
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    check_map = "10X98765432"
    total = sum(int(code[i]) * weights[i] for i in range(17))
    return check_map[total % 11] == code[17]


def _luhn_check(digits: str) -> bool:
    if not digits.isdigit() or not (16 <= len(digits) <= 19):
        return False
    # Exclude obvious phone/ID prefixes or all-same digits
    if len(set(digits)) == 1:
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


@dataclass(frozen=True)
class PIIEntity:
    entity_type: EntityLabel
    value: str
    placeholder: str
    start: int
    end: int


@dataclass
class RedactResult:
    redacted_text: str
    mapping: dict[str, str] = field(default_factory=dict)
    entities: list[PIIEntity] = field(default_factory=list)


# Precompiled patterns
_ID_CARD_18_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"[1-8]\d{5}[\s\-]?(?:19|20)\d{2}[\s\-]?(?:0[1-9]|1[0-2])[\s\-]?(?:0[1-9]|[12]\d|3[01])[\s\-]?\d{3}[\dXx]"
    r"(?![0-9A-Za-z])"
)
_ID_CARD_15_RE = re.compile(
    r"(?<![0-9A-Za-z])[1-8]\d{5}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}(?![0-9A-Za-z])"
)

_BANK_CARD_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:[3456]\d{3}(?:[\s\-]?\d{4}){3}(?:[\s\-]?\d{1,3})?)(?![0-9A-Za-z])"
)

_PHONE_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"(?:(?:\+?86)[\s\-]?)?"
    r"1[3-9]\d[\s\-]?\d{4}[\s\-]?\d{4}"
    r"(?![0-9A-Za-z])"
)

# Detailed Chinese address pattern: requires fine-grained address markers (路/街/道/巷/弄/号/栋/楼/单元/室/座/小区/村/院/花园/公寓/广场/大厦/宿舍)
_CN_PROV_CITY = (
    r"(?:(?:北京市?|天津市?|上海市?|重庆市?|"
    r"(?:河北|山西|辽宁|吉林|黑龙江|江苏|浙江|安徽|福建|江西|山东|河南|湖北|湖南|广东|海南|四川|贵州|云南|陕西|甘肃|青海|台湾)省|"
    r"(?:内蒙古|广西壮族|西藏|宁夏回族|新疆维吾尔)自治区|"
    r"(?:香港|澳门)特别行政区)[\s,，]?)?"
    r"(?:[\u4e00-\u9fa5]{2,4}市[\s,，]?)?"
    r"(?:[\u4e00-\u9fa5]{2,5}(?:区|县|旗|高新区|新区|开发区|经开区)[\s,，]?)?"
)
_ADDR_BODY = (
    r"[\u4e00-\u9fa5A-Za-z0-9\-]{2,18}"
    r"(?:大街|大道|大路|东路|西路|南路|北路|中路|路|街|道|巷|弄|胡同|里|村|镇|乡|小区|花园|公寓|家园|新村|广场|大厦|中心|园区|工业园|社区)"
    r"(?:[\u4e00-\u9fa5A-Za-z0-9\-#·—]{0,28}"
    r"(?:号院|号楼|号|栋|幢|座|楼|层|单元|室|房|户|弄|甲|乙|附\d+号?))+"
    r"(?:\d{2,4}(?:室|房|号)?)?"
)
_ADDRESS_RE = re.compile(_CN_PROV_CITY + _ADDR_BODY)

# Secondary colloquial mixed address triggered by explicit address context
_ADDR_CTX_RE = re.compile(
    r"(?:平时住在|现住在|家庭住址|收货地址|居住在|居住地|住址|地址|住在|现居|寄到|送到)\s*(?:是|为|[:：])?\s*"
    r"((?:[\u4e00-\u9fa5]{2,8}(?:省|市|区|县|新区|高新区|镇|街道))?[\u4e00-\u9fa5A-Za-z0-9\-#]{3,36}"
    r"(?:号院|号楼|号|栋|幢|座|楼|单元|室|房|弄|巷|村|小区|公寓|家园|花园|宿舍)[\u4e00-\u9fa5A-Za-z0-9\-#]{0,16})"
)

# Context-triggered name patterns (Chinese & foreign names)
_NAME_CTX_CN_RE = re.compile(
    r"(?:我叫|我是|姓名\s*[:：是为]?|名字\s*(?:叫|是|[:：])|叫我|本人\s*[:：]?|联系人\s*[:：]?|申请人\s*[:：]?|求职者\s*[:：]?|骑手\s*[:：]|真名\s*[:：]?)"
    r"\s*([\u4e00-\u9fa5]{2,5}(?:[·•\.][\u4e00-\u9fa5]{1,6})?)"
)

_NAME_HONORIFIC_RE = re.compile(
    r"(?<![\u4e00-\u9fa5])([\u4e00-\u9fa5]{2,3})(?:先生|女士|小姐|师傅|同学)(?![\u4e00-\u9fa5])"
)

_NAME_CTX_FOREIGN_RE = re.compile(
    r"(?:我叫|我是|姓名\s*[:：是为]?|名字\s*(?:叫|是|[:：])|叫我|联系人\s*[:：]?|my\s+name\s+is|i\s+am|name\s*[:：])\s*"
    r"([A-Z][A-Za-z'\-]+(?:\s+[A-Z][A-Za-z'\-]+|\s+[A-Z]\.?){1,3})",
    re.IGNORECASE,
)

# Standalone transliterated foreign name with middle dot: e.g. 艾米丽·布朗, 亚历山大·陈
_TRANSLIT_NAME_RE = re.compile(
    r"(?<![\u4e00-\u9fa5])([\u4e00-\u9fa5]{2,5}[·•][\u4e00-\u9fa5]{1,5})(?![\u4e00-\u9fa5])"
)


def _trim_cn_name(candidate: str) -> str | None:
    """Validate and trim a candidate Chinese name from contextual extraction."""
    if "·" in candidate or "•" in candidate or "." in candidate:
        # Transliterated foreign name like 迈克尔·乔丹
        parts = re.split(r"[·•\.]", candidate)
        if len(parts) == 2 and all(1 <= len(p) <= 6 for p in parts):
            if candidate not in NAME_STOPWORDS:
                return candidate
        return None

    # Trim trailing function words if regex over-grabbed (e.g. '我叫张三想报名' -> '张三')
    for length in (4, 3, 2):
        if len(candidate) < length:
            continue
        sub = candidate[:length]
        if length == 4 and not any(sub.startswith(cs) for cs in COMPOUND_SURNAMES):
            continue
        if length in (2, 3) and sub[0] not in SINGLE_SURNAMES and not any(
            sub.startswith(cs) for cs in COMPOUND_SURNAMES
        ):
            continue
        if sub in NAME_STOPWORDS:
            continue
        if any(sub.endswith(ch) for ch in NON_NAME_TAIL_CHARS):
            continue
        # Reject if any 2-char stopword is a prefix/suffix when length >= 3
        if length == 3 and (sub[:2] in NAME_STOPWORDS or sub[1:] in NAME_STOPWORDS):
            # Try shrinking to 2 chars (e.g. 张三想 -> 张三)
            if sub[:2] not in NAME_STOPWORDS and not any(sub[:2].endswith(c) for c in NON_NAME_TAIL_CHARS):
                return sub[:2]
            continue
        return sub
    return None


class PIIRedactor:
    """
    Deterministic, zero-external-API PII redactor for recruitment dialogues and records.
    Replaces detected PII with `〔类型_序号〕` and supports exact restoration via mapping.
    """

    def redact(self, text: str) -> RedactResult:
        if not text:
            return RedactResult(redacted_text=text)

        norm = _normalize_for_numeric(text)
        # Collect candidate spans: (priority, start, end, entity_type, raw_value)
        # Priority order: 身份证号 > 银行卡号 > 手机号 > 详细地址 > 姓名
        candidates: list[tuple[int, int, int, EntityLabel, str]] = []

        # 1. ID cards (18-digit validated, then 15-digit)
        for m in _ID_CARD_18_RE.finditer(norm):
            compact = re.sub(r"[\s\-]", "", m.group(0))
            if _is_valid_id_card_18(compact):
                candidates.append((1, m.start(), m.end(), "身份证号", text[m.start():m.end()]))

        for m in _ID_CARD_15_RE.finditer(norm):
            # Only treat 15-digit as ID if context indicates ID card to avoid order/tracking numbers
            ctx_window = text[max(0, m.start() - 10):min(len(text), m.end() + 6)]
            if any(k in ctx_window for k in ("身份证", "证件", "ID", "id", "证号")):
                candidates.append((1, m.start(), m.end(), "身份证号", text[m.start():m.end()]))

        # 2. Bank cards (Luhn validated)
        for m in _BANK_CARD_RE.finditer(norm):
            digits = re.sub(r"\D", "", m.group(0))
            if _luhn_check(digits):
                candidates.append((2, m.start(), m.end(), "银行卡号", text[m.start():m.end()]))

        # 3. Mobile phones (11-digit Mainland China, with optional +86 / spaces / hyphens)
        for m in _PHONE_RE.finditer(norm):
            raw_seg = text[m.start():m.end()]
            digits = re.sub(r"\D", "", m.group(0))
            if digits.startswith("86") and len(digits) == 13:
                digits = digits[2:]
            if len(digits) == 11 and digits[0] == "1" and digits[1] in "3456789":
                candidates.append((3, m.start(), m.end(), "手机号", raw_seg))

        # 4. Detailed addresses (structured + context-triggered)
        lead_verb_re = re.compile(r"^(?:平时住在|现住在|家庭住址|收货地址|居住在|居住地|住址|地址|住在|现居|寄到|送到|在)\s*(?:是|为|[:：])?\s*")
        for m in _ADDRESS_RE.finditer(text):
            raw_m = m.group(0)
            lv = lead_verb_re.match(raw_m)
            offset = lv.end() if lv else 0
            val = raw_m[offset:].strip(" ，,。;；")
            # Trim trailing conversational verb/phrase if attached
            val = re.split(r"(?:手机|电话|联系|我叫|我是|姓名|身份证|银行卡|，|,|。|；|;)", val)[0].strip()
            if len(val) >= 6:
                st = m.start() + offset
                candidates.append((4, st, st + len(val), "详细地址", val))

        for m in _ADDR_CTX_RE.finditer(text):
            grp = m.group(1)
            val = re.split(r"(?:手机|电话|联系|我叫|我是|姓名|身份证|银行卡|，|,|。|；|;)", grp)[0].strip()
            if len(val) >= 5:
                st = m.start(1)
                candidates.append((4, st, st + len(val), "详细地址", val))

        # 5. Names (foreign context, transliterated, Chinese context, honorifics)
        for m in _NAME_CTX_FOREIGN_RE.finditer(text):
            val = m.group(1).strip()
            if len(val.split()) >= 2:
                candidates.append((5, m.start(1), m.end(1), "姓名", val))

        translit_prefix_re = re.compile(r"^(?:我叫|我是|叫我|本人|姓名|联系人|申请人|求职者|骑手)")
        for m in _TRANSLIT_NAME_RE.finditer(text):
            raw_t = m.group(1)
            pm = translit_prefix_re.match(raw_t)
            off = pm.end() if pm else 0
            val = raw_t[off:]
            if val and val not in NAME_STOPWORDS:
                st = m.start(1) + off
                candidates.append((5, st, st + len(val), "姓名", val))

        for m in _NAME_CTX_CN_RE.finditer(text):
            raw_cand = m.group(1)
            trimmed = _trim_cn_name(raw_cand)
            if trimmed:
                st = m.start(1)
                candidates.append((5, st, st + len(trimmed), "姓名", trimmed))

        for m in _NAME_HONORIFIC_RE.finditer(text):
            raw_cand = m.group(1)
            trimmed = _trim_cn_name(raw_cand)
            if trimmed and len(trimmed) == len(raw_cand):
                candidates.append((5, m.start(1), m.end(1), "姓名", trimmed))

        # Resolve overlaps: higher priority (smaller int) wins, then longer span, then earlier start
        candidates.sort(key=lambda item: (item[0], -(item[2] - item[1]), item[1]))
        selected: list[tuple[int, int, EntityLabel, str]] = []
        for _prio, st, en, etype, val in candidates:
            if any(not (en <= s_st or st >= s_en) for s_st, s_en, _, _ in selected):
                continue
            selected.append((st, en, etype, val))

        # Sort left-to-right for deterministic sequential placeholder numbering
        selected.sort(key=lambda item: item[0])

        counters: dict[str, int] = {}
        value_to_placeholder: dict[tuple[str, str], str] = {}
        mapping: dict[str, str] = {}
        entities: list[PIIEntity] = []
        parts: list[str] = []
        cursor = 0

        for st, en, etype, val in selected:
            parts.append(text[cursor:st])
            key = (etype, val)
            if key in value_to_placeholder:
                placeholder = value_to_placeholder[key]
            else:
                counters[etype] = counters.get(etype, 0) + 1
                placeholder = f"〔{etype}_{counters[etype]}〕"
                value_to_placeholder[key] = placeholder
                mapping[placeholder] = val
            parts.append(placeholder)
            entities.append(PIIEntity(entity_type=etype, value=val, placeholder=placeholder, start=st, end=en))
            cursor = en

        parts.append(text[cursor:])
        return RedactResult(redacted_text="".join(parts), mapping=mapping, entities=entities)

    def restore(self, redacted_text: str, mapping: dict[str, str]) -> str:
        """Restore placeholders in controlled environment."""
        result = redacted_text
        for placeholder, original in mapping.items():
            result = result.replace(placeholder, original)
        return result
