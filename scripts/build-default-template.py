# 既定テンプレート（アクセス許可証）を、schema.sql / migrations 用の SQL に変換する
# 使い方: python3 scripts/build-default-template.py > /tmp/seed.sql
import json, pathlib

html = pathlib.Path(__file__).resolve().parent.parent.joinpath('templates/default-access-pass.html').read_text(encoding='utf-8')
design = {
    'html': html,
    'title': 'アクセス許可証',
    'company': 'sennin_sugar',
    'overview': '本証は、sennin_sugarが製作するサイトへのアクセスを許可された方に発行する証明書です。',
    'rules': '・本証は許可された本人のみ使用できます。\n・第三者への貸与、譲渡は禁止されています。',
    'contact': 'MAIL: xianrensugar@gmail.com',
    'issuerInfo': 'sorachat運営チーム',
}
text = json.dumps(design, ensure_ascii=False).replace("'", "''")
print(
    "INSERT OR IGNORE INTO card_templates (id, name, design, created_at, updated_at) "
    f"VALUES ('default-access-pass', 'アクセス許可証（標準）', '{text}', 1765843200, 1765843200);"
)
