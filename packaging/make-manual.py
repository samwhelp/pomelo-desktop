#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""從 docs/使用手冊.md.in 產生某個發行版的使用手冊。

    python3 packaging/make-manual.py ubuntu|debian|fedora|rocky 版本 [架構] [語言] > 使用手冊[.語言].md

語言（第四個參數）預設 zh-TW，讀 docs/使用手冊.md.in；其他語言讀 docs/使用手冊.<語言碼>.md.in（例如 en），
輸出檔名由呼叫者決定（build-all.sh：繁中 使用手冊.md，其他 使用手冊.<語言碼>.md）。
翻譯檔的 <!--if-->／<!--endif--> 條件、{{…}} 佔位符、指令、程式碼區塊、檔名、路徑、鍵名一律原樣保留，
{{電腦}}、{{名稱}} 這類「整句文字」的佔位符取值在下面 L10N 表裡每種語言各給一份，沒給的語言退回繁中。

範本裡用 <!--if 條件--> … <!--endif--> 包住只給某些發行版看的段落（條件：ubuntu、debian、deb、fedora、rocky、rpm），
{{名稱}} 之類的會換成這個發行版的文字。
"""
import datetime, os, re, sys

which, version = sys.argv[1], sys.argv[2]
info = {
    'ubuntu': {'名稱': 'Ubuntu', '架構': 'amd64', '預設登入畫面': 'Ubuntu', 'tags': {'ubuntu', 'deb'}},
    'debian': {'名稱': 'Debian 13', '架構': 'amd64', '預設登入畫面': 'Debian', 'tags': {'debian', 'deb'}},
    'fedora': {'名稱': 'Fedora 44／45', '架構': 'x86_64', '預設登入畫面': 'Fedora Workstation', 'tags': {'fedora', 'rpm'}},
    'rocky': {'名稱': 'Rocky Linux 9', '架構': 'x86_64', '預設登入畫面': 'Rocky Linux', 'tags': {'rocky', 'rpm'}},
}[which]
# 第三個參數是架構（arm64／aarch64 時手冊寫 ARM 電腦）；沒給就用上面的預設（x86）
arch = sys.argv[3] if len(sys.argv) > 3 else ''
info['電腦'] = '64 位元 x86 電腦'
if arch in ('arm64', 'aarch64'):
    info['架構'] = 'arm64（aarch64）' if which != 'fedora' and which != 'rocky' else 'aarch64'
    info['電腦'] = '64 位元 ARM 電腦（例如樹莓派 5、Ampere 伺服器）'
lang = sys.argv[4] if len(sys.argv) > 4 else 'zh-TW'
# 各語言的佔位符文字（只列跟繁中不同的）；新增語言時在這裡加一列
L10N = {
    'en': {'電腦': '64-bit x86 computer', 'ARM電腦': '64-bit ARM computer (for example Raspberry Pi 5, Ampere servers)',
           'fedora名稱': 'Fedora 44 / 45'},
    'de': {'電腦': '64-Bit-x86-Computer', 'ARM電腦': '64-Bit-ARM-Computer (zum Beispiel Raspberry Pi 5, Ampere-Server)', 'fedora名稱': 'Fedora 44 / 45'},
    'fr': {'電腦': 'ordinateur x86 64 bits', 'ARM電腦': 'ordinateur ARM 64 bits (par exemple Raspberry Pi 5, serveurs Ampere)', 'fedora名稱': 'Fedora 44 / 45'},
    'es': {'電腦': 'equipo x86 de 64 bits', 'ARM電腦': 'equipo ARM de 64 bits (por ejemplo Raspberry Pi 5, servidores Ampere)', 'fedora名稱': 'Fedora 44 / 45'},
    'it': {'電腦': 'computer x86 a 64 bit', 'ARM電腦': 'computer ARM a 64 bit (ad esempio Raspberry Pi 5, server Ampere)', 'fedora名稱': 'Fedora 44 / 45'},
    'pt_BR': {'電腦': 'computador x86 de 64 bits', 'ARM電腦': 'computador ARM de 64 bits (por exemplo, Raspberry Pi 5, servidores Ampere)', 'fedora名稱': 'Fedora 44 / 45'},
    'pt_PT': {'電腦': 'computador x86 de 64 bits', 'ARM電腦': 'computador ARM de 64 bits (por exemplo, Raspberry Pi 5, servidores Ampere)', 'fedora名稱': 'Fedora 44 / 45'},
    'nl': {'電腦': '64-bits x86-computer', 'ARM電腦': '64-bits ARM-computer (bijvoorbeeld Raspberry Pi 5, Ampere-servers)', 'fedora名稱': 'Fedora 44 / 45'},
    'pl': {'電腦': '64-bitowy komputer x86', 'ARM電腦': '64-bitowy komputer ARM (na przykład Raspberry Pi 5, serwery Ampere)', 'fedora名稱': 'Fedora 44 / 45'},
    'ru': {'電腦': '64-разрядный компьютер x86', 'ARM電腦': '64-разрядный компьютер ARM (например, Raspberry Pi 5, серверы Ampere)', 'fedora名稱': 'Fedora 44 / 45'},
    'uk': {'電腦': '64-розрядний комп\'ютер x86', 'ARM電腦': '64-розрядний комп\'ютер ARM (наприклад, Raspberry Pi 5, сервери Ampere)', 'fedora名稱': 'Fedora 44 / 45'},
    'tr': {'電腦': '64 bit x86 bilgisayar', 'ARM電腦': '64 bit ARM bilgisayar (örneğin Raspberry Pi 5, Ampere sunucuları)', 'fedora名稱': 'Fedora 44 / 45'},
}
loc = L10N.get(lang, {})
if lang != 'zh-TW':
    if 'ARM電腦' not in loc or '電腦' not in loc:
        sys.exit('make-manual.py：語言 %s 還沒有在 L10N 登錄佔位符文字' % lang)
    info['電腦'] = loc['電腦']
    if which == 'fedora' and 'fedora名稱' in loc:
        info['名稱'] = loc['fedora名稱']
if arch in ('arm64', 'aarch64') and lang != 'zh-TW':
    info['電腦'] = loc['ARM電腦']
fname = '使用手冊.md.in' if lang == 'zh-TW' else '使用手冊.%s.md.in' % lang
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'docs', fname), encoding='utf-8').read()

out, keep = [], [True]
for line in src.split('\n'):
    m = re.fullmatch(r'\s*<!--if (\w+)-->\s*', line)
    if m:
        keep.append(keep[-1] and m.group(1) in info['tags'])
        continue
    if re.fullmatch(r'\s*<!--endif-->\s*', line):
        keep.pop()
        continue
    if keep[-1]:
        out.append(line)
text = '\n'.join(out)
text = re.sub(r'\n{3,}', '\n\n', text)   # 拿掉段落後留下的多餘空行
# 日期：這一版在 CHANGELOG.txt 標的發行日期（找不到才用今天）
released = datetime.date.today().isoformat()
try:
    m = re.search(r'^%s 更新（(\d{4}-\d{2}-\d{2})）' % re.escape(version),
                  open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'CHANGELOG.txt'), encoding='utf-8').read(), re.M)
    if m:
        released = m.group(1)
except OSError:
    pass
for k, v in {**info, '版本': version, '日期': released}.items():
    if isinstance(v, str):
        text = text.replace('{{%s}}' % k, v)
assert '{{' not in text and '<!--' not in text, '範本還有沒換掉的標記'
sys.stdout.write(text)
