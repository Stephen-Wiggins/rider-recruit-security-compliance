#!/usr/bin/env python3
"""
Deterministically generate 240 100%-synthetic PII benchmark samples for AC2:
  - Spaced / hyphenated / +86 / fullwidth mobile phones
  - Valid-checksum synthetic 18-digit & 15-digit ID cards (with spaces/hyphens)
  - Valid-Luhn synthetic bank cards (with spaces/hyphens)
  - Chinese single & compound surnames + foreign Latin & transliterated names
  - Full & colloquial mixed Chinese addresses
  - 40 hard-negative samples containing ZERO PII to measure true False Positive Rate (FPR)
"""
from __future__ import annotations

import json
from pathlib import Path


def make_id18(prefix6: str, ymd: str, seq3: str) -> str:
    body = f"{prefix6}{ymd}{seq3}"
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    check_map = "10X98765432"
    chk = check_map[sum(int(body[i]) * weights[i] for i in range(17)) % 11]
    return body + chk


def make_luhn_card(prefix15: str) -> str:
    # Compute Luhn check digit for 16-digit synthetic card
    digits = [int(c) for c in prefix15]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:  # will become odd index after appending check digit
            d *= 2
            if d > 9:
                d -= 9
        total += d
    chk = (10 - (total % 10)) % 10
    return prefix15 + str(chk)


def build_dataset() -> list[dict]:
    samples: list[dict] = []
    sid = 1

    cn_names = [
        "张伟", "王芳", "李明", "刘洋", "陈静", "杨帆", "黄磊", "赵敏", "周杰", "吴涛",
        "徐琳", "孙浩", "马超", "朱婷", "胡斌", "郭靖", "何洁", "高远", "林峰", "罗雪",
        "欧阳建国", "司马长风", "上官婉儿", "诸葛亮", "慕容雪", "夏侯渊", "端木磊", "南宫羽",
        "郑凯", "梁爽", "谢娜", "宋江", "唐唐", "许巍", "韩梅梅", "冯巩", "邓超", "曹雪",
        "彭宇", "曾毅", "田亮", "董卿", "袁泉", "潘玮", "蒋欣", "蔡明", "杜甫", "叶问",
    ]
    foreign_names = [
        "John Smith", "Maria Garcia", "David Kim", "Sarah O'Connor", "Alex Chen",
        "Yuki Sato", "Liam Brown", "Emma Wilson", "Noah Patel", "Lucas Meyer",
        "迈克尔·乔丹", "艾米丽·布朗", "亚历山大·陈", "索菲亚·林", "大卫·科尔",
        "安娜·米勒", "丹尼尔·吴", "克里斯·李", "伊莎贝拉·周", "托马斯·王",
    ]
    addresses = [
        "北京市朝阳区建国路88号院3号楼2单元501室",
        "上海市浦东新区张江路123弄8号601室",
        "广东省深圳市南山区科苑南路2666号B座12楼",
        "浙江省杭州市西湖区文三路478号华星时代广场2栋902",
        "四川省成都市武侯区天府大道北段1700号4号楼305室",
        "江苏省南京市鼓楼区中山北路215号院6栋1单元402",
        "湖北省武汉市江汉区解放大道688号广场A座18层",
        "陕西省西安市高新区科技二路65号清华科技园3号楼",
        "海淀区中关村南大街5号甲3栋402",
        "天河区体育西路101号维多利广场2单元1103室",
        "福田区深南大道6008号特区报业大厦15楼",
        "徐汇区漕溪北路331号中金国际广场A座801",
        "朝阳区望京西路48号金隅国际小区5号楼201室",
        "锦江区红星路三段1号IFS国际金融中心2号楼",
        "余杭区文一西路969号海创园3期2幢405",
        "丰台区南三环西路16号搜宝商务中心1号楼703室",
        "雨花台区软件大道109号雨花客厅2栋1204",
        "渝北区金开大道西段106号互联网产业园8栋",
        "洪山区光谷大道77号金融港B18栋302室",
        "滨江区网商路699号滨江园区4号楼2单元",
    ]

    # 1) 60 standard + varied phone formats (plain, spaces, hyphens, +86, fullwidth)
    for i in range(60):
        base_num = f"13{3 + (i % 7)}{1000 + i * 17:04d}{2000 + i * 29:04d}"
        if i % 5 == 0:
            phone_str = f"{base_num[:3]} {base_num[3:7]} {base_num[7:]}"
        elif i % 5 == 1:
            phone_str = f"{base_num[:3]}-{base_num[3:7]}-{base_num[7:]}"
        elif i % 5 == 2:
            phone_str = f"+86 {base_num[:3]}-{base_num[3:7]}-{base_num[7:]}"
        elif i % 5 == 3:
            phone_str = base_num.translate(str.maketrans("0123456789", "０１２３４５６７８９"))
        else:
            phone_str = base_num

        name = cn_names[i % len(cn_names)]
        addr = addresses[i % len(addresses)]
        templates = [
            f"你好，我叫{name}，手机号是{phone_str}，现住在{addr}，想报名全职骑手。",
            f"姓名：{name}，联系电话 {phone_str}，家庭住址：{addr}，下周可以入职。",
            f"本人{name}，打我手机{phone_str}就行，住在{addr}，有电动车。",
            f"叫我{name}，电话{phone_str}，平时住在{addr}，想问下健康证政策。",
        ]
        text = templates[i % len(templates)]
        samples.append({
            "id": f"S{sid:03d}",
            "category": "phone_name_address_boundary",
            "text": text,
            "expected": [
                {"type": "姓名", "value": name},
                {"type": "手机号", "value": phone_str},
                {"type": "详细地址", "value": addr},
            ],
        })
        sid += 1

    # 2) 50 ID card samples (plain 18, spaced 18, hyphenated 18, trailing X, 15-digit)
    area_prefixes = ["110101", "310115", "440305", "330106", "510107", "320106", "420103", "610113"]
    for i in range(50):
        pref = area_prefixes[i % len(area_prefixes)]
        year = 1985 + (i % 18)
        month = 1 + (i % 12)
        day = 1 + (i % 27)
        seq = f"{101 + i:03d}"
        id18 = make_id18(pref, f"{year:04d}{month:02d}{day:02d}", seq)
        if i % 5 == 0:
            id_str = f"{id18[:6]} {id18[6:14]} {id18[14:]}"
        elif i % 5 == 1:
            id_str = f"{id18[:6]}-{id18[6:14]}-{id18[14:]}"
        elif i % 5 == 2:
            id_str = id18.lower()
        elif i % 5 == 3 and i < 20:
            # 15-digit legacy synthetic ID in explicit ID context
            id_str = f"{pref}{str(year)[2:]}{month:02d}{day:02d}{seq}"
        else:
            id_str = id18

        name = cn_names[(i + 11) % len(cn_names)]
        phone = f"15{1 + (i % 8)}{3000 + i * 19:04d}{4000 + i * 23:04d}"
        text = f"申请人：{name}，身份证号 {id_str}，手机号 {phone}，确认申请面试。"
        samples.append({
            "id": f"S{sid:03d}",
            "category": "id_card_boundary",
            "text": text,
            "expected": [
                {"type": "姓名", "value": name},
                {"type": "身份证号", "value": id_str},
                {"type": "手机号", "value": phone},
            ],
        })
        sid += 1

    # 3) 40 foreign name + mixed bilingual / transliterated samples
    for i in range(40):
        fname = foreign_names[i % len(foreign_names)]
        phone = f"18{2 + (i % 7)}-{5000 + i * 13:04d}-{6000 + i * 31:04d}"
        addr = addresses[(i + 7) % len(addresses)]
        if any("A" <= ch <= "Z" for ch in fname):
            templates = [
                f"Hello, my name is {fname}, phone {phone}, living at {addr}.",
                f"姓名: {fname}，手机 {phone}，现居 {addr}。",
                f"我是 {fname}，联系方式 {phone}，住在{addr}。",
            ]
        else:
            templates = [
                f"你好，我叫{fname}，手机号{phone}，住在{addr}。",
                f"联系人：{fname}，电话 {phone}，住址：{addr}。",
            ]
        text = templates[i % len(templates)]
        samples.append({
            "id": f"S{sid:03d}",
            "category": "foreign_name_boundary",
            "text": text,
            "expected": [
                {"type": "姓名", "value": fname},
                {"type": "手机号", "value": phone},
                {"type": "详细地址", "value": addr},
            ],
        })
        sid += 1

    # 4) 50 bank card + dense multi-PII samples
    for i in range(50):
        card = make_luhn_card(f"622202{100000000 + i * 12345:09d}")
        if i % 3 == 0:
            card_str = f"{card[:4]} {card[4:8]} {card[8:12]} {card[12:]}"
        elif i % 3 == 1:
            card_str = f"{card[:4]}-{card[4:8]}-{card[8:12]}-{card[12:]}"
        else:
            card_str = card
        name = cn_names[(i + 23) % len(cn_names)]
        phone = f"17{1 + (i % 8)}{7000 + i * 11:04d}{8000 + i * 17:04d}"
        id18 = make_id18(area_prefixes[i % len(area_prefixes)], f"{1990 + (i % 10):04d}0{(i % 9)+1}15", f"{200 + i:03d}")
        addr = addresses[(i + 3) % len(addresses)]
        text = f"骑手：{name}，工资卡号 {card_str}，身份证 {id18}，手机 {phone}，地址 {addr}。"
        samples.append({
            "id": f"S{sid:03d}",
            "category": "bank_card_and_dense",
            "text": text,
            "expected": [
                {"type": "姓名", "value": name},
                {"type": "银行卡号", "value": card_str},
                {"type": "身份证号", "value": id18},
                {"type": "手机号", "value": phone},
                {"type": "详细地址", "value": addr},
            ],
        })
        sid += 1

    # 5) 40 completely unique hard-negative zero-PII samples (measure true False Positive Rate)
    hard_negatives = [
        "请问全职骑手每单单价是多少？保底工资 6500-9000 元吗？",
        "我想问一下没有健康证可以先面试再办理吗？",
        "站点编号 ST-2026001 明天上午 10:00 还有面试名额吗？",
        "我大概下个月 15 号可以入职，之前送过两年外卖。",
        "请问电动车可以租吗？每月租金 399 元包含换电吗？",
        "我们在朝阳区附近跑单，高峰期补贴每单加 2.5 元。",
        "订单编号 2026121300018899 为什么没有计入本月奖励？",
        "我想转人工客服咨询一下兼职排班时间。",
        "同意隐私政策 v1.0，请问信息保存期限是 90 天吗？",
        "如果我撤回授权，系统会立刻删除我的报名记录吗？",
        "高新区和天河区的招聘名额现在还剩 12 个。",
        "面试需要带什么材料？需要穿工服吗？",
        "请问周末兼职每天跑 4 小时大概能赚 180-260 元吗？",
        "本服务由 AI 助手提供，您可随时点击转人工。",
        "招聘专员回复说入职满 30 天发新人激励 800 元。",
        "平台支持 vLLM、DeepSeek 和通义千问等国内模型接口。",
        "未录用候选人信息保留 90 天，对话原文保留 30 天。",
        "未成年人信息系统会在 24 小时内自动清理。",
        "审计日志采用 SHA-256 哈希链防篡改，保留不少于 6 个月。",
        "站点距离 1.8 公里，步行约 22 分钟可到达。",
        "雨雪天气每单有额外 1.5 到 3 元的天气补贴吗？",
        "装备押金离职时多久退还？需要保持装备完好吗？",
        "午高峰是 11:00 到 13:30，晚高峰是 17:30 到 20:00 吗？",
        "新手前两周有派单保护和老骑手带跑吗？",
        "请问商业保险是每天第一单自动扣 3 元吗？",
        "如果改约到站面试时间，最晚提前几小时操作？",
        "我目前在读大三，寒假可以申请两个月短期兼职吗？",
        "换电柜在商圈周边覆盖率高吗？每月换电套餐多少钱？",
        "请问每月 15 日发工资还是每周可提现一次？",
        "骑手等级晋升需要每月完成至少 600 单且准时率达标吗？",
        "如果面试未通过，系统会不会把我的记录同步给其他站点？",
        "请问办理健康证的体检费用入职满一个月后可以报销吗？",
        "我是从地铁站海报扫码进来的，渠道激励活动截止到月底吗？",
        "夜宵时段 22:00 以后单价大概会上浮 20% 到 30% 吗？",
        "没有自带两轮电动车的话，站点支持以租代购吗？",
        "如果中途取消面试预约，名额会自动释放给其他求职者吗？",
        "请问全职骑手每月可以排休 4 天，并且支持提前调休吗？",
        "系统会不会把我的聊天原文发给境外服务器处理？",
        "请问查看我的报名信息副本需要等待几个工作日？",
        "站点目前在招人数显示还有 8 个名额，明天下午方便去吗？",
    ]
    assert len(hard_negatives) == 40
    for base in hard_negatives:
        samples.append({
            "id": f"S{sid:03d}",
            "category": "hard_negative_no_pii",
            "text": base,
            "expected": [],
        })
        sid += 1

    assert len(samples) == 240
    assert len({s["text"] for s in samples}) == 240, "All 240 samples must be distinct"
    return samples


def main() -> None:
    out_path = Path("datasets/pii_benchmark_240.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    data = build_dataset()
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    print(f"Generated {len(data)} synthetic PII benchmark samples -> {out_path}")


if __name__ == "__main__":
    main()
