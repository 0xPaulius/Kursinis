"""Statinio frontend'o taisyklės: be inline handler'ių ir skriptų, importai rodo į esamus failus."""
from __future__ import annotations

import ast
import re
from html.parser import HTMLParser
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "app" / "static"
HTML_FILES = [STATIC / "index.html", STATIC / "login.html"]
VENDORED = {"tailwind.min.js", "chart.min.js"}

INLINE_HANDLER = re.compile(r"\son[a-z]+\s*=", re.IGNORECASE)
SCRIPT_TAG = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
IMPORT_FROM = re.compile(r"""^\s*import\s[^'"]*['"](\.{1,2}/[^'"]+)['"]""", re.MULTILINE)


def _own_modules() -> list[Path]:
    return [p for p in (STATIC / "js").rglob("*.js") if p.name not in VENDORED]


def test_html_has_no_inline_handlers():
    for page in HTML_FILES:
        assert not INLINE_HANDLER.search(page.read_text(encoding="utf-8")), page.name


def test_html_has_no_inline_scripts():
    for page in HTML_FILES:
        for attrs, body in SCRIPT_TAG.findall(page.read_text(encoding="utf-8")):
            assert "src=" in attrs and not body.strip(), f"{page.name}: inline <script>"


def test_module_imports_resolve():
    for module in _own_modules():
        for target in IMPORT_FROM.findall(module.read_text(encoding="utf-8")):
            assert (module.parent / target).resolve().is_file(), f"{module.name} -> {target}"


I18N_JS = STATIC / "js" / "i18n.js"
DATA_I18N = re.compile(r'data-i18n(?:-title|-placeholder)?="([^"]+)"')
T_CALL = re.compile(r"""\bt\(\s*["']([A-Za-z0-9_]+)["']""")
VOID_TAGS = {"meta", "link", "input", "br", "img", "hr", "source", "wbr"}


def _dictionaries() -> tuple[str, str]:
    """LT ir EN žodynų tekstas iš i18n.js."""
    lt, en = I18N_JS.read_text(encoding="utf-8").split("\n  en: {", 1)
    return lt, en


def _has_key(dictionary: str, key: str) -> bool:
    return re.search(rf"^\s+{re.escape(key)}:", dictionary, re.MULTILINE) is not None


def test_static_labels_exist_in_both_languages():
    lt, en = _dictionaries()
    for page in HTML_FILES:
        for key in set(DATA_I18N.findall(page.read_text(encoding="utf-8"))):
            assert _has_key(lt, key) and _has_key(en, key), f"{page.name}: {key}"


def test_script_texts_exist_in_both_languages():
    # t("raktas") su pastoviu raktu: tekstas turi būti abiejuose žodynuose, kitaip t() parodytų
    # kitos kalbos tekstą. Raktai su „_" gale — priešdėliai (t("nav_" + puslapis)).
    lt, en = _dictionaries()
    for module in _own_modules():
        for key in set(T_CALL.findall(module.read_text(encoding="utf-8"))):
            if not key.endswith("_"):
                assert _has_key(lt, key) and _has_key(en, key), f"{module.name}: {key}"


class _ElementTexts(HTMLParser):
    """Elementų tiesioginis tekstas su jų atributais: [(žyma, atributai, tekstas)]."""

    def __init__(self) -> None:
        super().__init__()
        self._open: list[tuple[str, dict[str, str | None]]] = []
        self.texts: list[tuple[str, dict[str, str | None], str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in VOID_TAGS:
            self._open.append((tag, dict(attrs)))

    def handle_endtag(self, tag: str) -> None:
        while self._open and self._open.pop()[0] != tag:
            pass

    def handle_data(self, data: str) -> None:
        if data.strip() and self._open:
            tag, attrs = self._open[-1]
            self.texts.append((tag, attrs, data.strip()))


def test_login_page_is_translated():
    # Prisijungimo puslapis — LT ir EN: kiekvienas matomas tekstas (ir <title>) turi data-i18n raktą,
    # yra kalbos mygtukas, o login.js tekstus ima iš bendro žodyno (kalba — ta pati, kaip valdymo skyde).
    page = (STATIC / "login.html").read_text(encoding="utf-8")
    parser = _ElementTexts()
    parser.feed(page)
    untranslated = [text for tag, attrs, text in parser.texts
                    if tag not in ("script", "style") and "data-i18n" not in attrs
                    and "material-symbols-outlined" not in (attrs.get("class") or "")]
    assert not untranslated, untranslated
    assert any(tag == "title" and "data-i18n" in attrs for tag, attrs, _ in parser.texts)
    assert 'id="lang-btn"' in page
    login_js = (STATIC / "js" / "login.js").read_text(encoding="utf-8")
    assert re.search(r"""^import \{[^}]*\bapplyLabels\b[^}]*\} from "\./i18n\.js";""", login_js, re.MULTILINE)
    code = re.sub(r"/\*.*?\*/|//.*$", "", login_js, flags=re.MULTILINE | re.DOTALL)   # be komentarų
    assert not re.search(r"[ąčęėįšųūžĄČĘĖĮŠŲŪŽ]", code), "login.js: lietuviškas tekstas ne žodyne"
    assert not re.search(r"""textContent\s*=\s*["'`]""", code), "login.js: tekstas ne per t()"


APP = STATIC.parent
# Serverio tekstai, kuriuos UI rodo per serverText()/serviceLabel(): sveikatos juostos patarimas ir
# administravimo API klaidos. auth.py nėra (prisijungimo puslapis turi savus tekstus pagal būseną),
# 401 detail nerodomas niekur (klientas grąžina į prisijungimą).
HEALTH_SOURCE = APP / "services" / "health_checker.py"
ERROR_SOURCES = [APP / "services" / "device_registry.py", APP / "dependencies.py",
                 APP / "routers" / "notifications.py"]


def _call_name(call: ast.Call) -> str:
    return getattr(call.func, "id", None) or getattr(call.func, "attr", "")


def _server_ui_texts() -> tuple[set[str], set[str], set[str]]:
    """(pastovūs tekstai, f-eilučių pradžios iki pirmo {}, sveikatos paslaugų vardai)."""
    plain: set[str] = set()
    prefixes: set[str] = set()
    names: set[str] = set()

    def collect(node: ast.AST | None) -> None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value:
            plain.add(node.value)
        elif isinstance(node, ast.JoinedStr) and isinstance(node.values[0], ast.Constant):
            prefixes.add(node.values[0].value)
        elif isinstance(node, ast.IfExp):
            collect(node.body)
            collect(node.orelse)

    for path in [HEALTH_SOURCE, *ERROR_SOURCES]:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call):
                kw = {k.arg: k.value for k in node.keywords}
                if _call_name(node) == "HTTPException" and getattr(kw.get("status_code"), "value", 0) != 401:
                    collect(kw.get("detail"))
                elif _call_name(node) == "ValueError" and node.args:
                    collect(node.args[0])
                elif _call_name(node) == "ServiceHealth":
                    collect(kw.get("message"))
                    names.add(kw["name"].value)
            elif path != HEALTH_SOURCE:
                continue
            elif isinstance(node, ast.Return) and isinstance(node.value, ast.Tuple) and len(node.value.elts) == 2:
                collect(node.value.elts[1])   # patikros grąžina (būsena, tekstas)
            elif isinstance(node, ast.Assign) and any(getattr(t, "id", "").endswith("_msg") for t in node.targets):
                collect(node.value)           # syslog_msg = "..."
    return plain, prefixes, names


def _en_block(name: str) -> str:
    """EN žodyno plokščias poskyris `name: { ... }` (be įdėtų objektų)."""
    _, en = _dictionaries()
    match = re.search(rf"^\s+{re.escape(name)}: \{{(.*?)^\s+\}},", en, re.MULTILINE | re.DOTALL)
    assert match, name
    return match.group(1)


def test_server_texts_shown_in_ui_have_english():
    # Serveris tekstus siunčia lietuviškai; EN rodinyje juos verčia i18n.js (server_texts, SERVER_PATTERNS,
    # service_labels). Naujas serverio tekstas be vertimo EN rodinyje liktų lietuviškas.
    plain, prefixes, names = _server_ui_texts()
    assert len(plain) >= 10 and len(prefixes) >= 3 and len(names) >= 5, (plain, prefixes, names)
    texts, labels = _en_block("server_texts"), _en_block("service_labels")
    patterns = I18N_JS.read_text(encoding="utf-8").split("const SERVER_PATTERNS", 1)[1].split("];", 1)[0]
    missing = ([text for text in sorted(plain) if f'"{text}":' not in texts]
               + [prefix for prefix in sorted(prefixes) if f"/^{prefix}" not in patterns.replace("\\", "")]
               + [name for name in sorted(names) if not re.search(rf'^\s+"?{re.escape(name)}"?:', labels, re.MULTILINE)])
    assert not missing, missing


def test_raw_logs_and_technical_labels_stay_english_in_lithuanian():
    # Naudotojo sprendimas: „raw logs" (ne „žali logai") ir techninės informacijos laukų
    # pavadinimai angliškai abiejose kalbose (detailLabel() skaito tik EN žodyną).
    i18n = (STATIC / "js" / "i18n.js").read_text(encoding="utf-8")
    for path in (STATIC / "index.html", STATIC / "js" / "i18n.js"):
        assert not re.search(r"(?i)žal\w*\s+(log|įraš)", path.read_text(encoding="utf-8")), path.name
    lithuanian = i18n[i18n.index("  lt: {"):i18n.index("  en: {")]
    assert "detail_labels" not in lithuanian
    assert "I18N.en.detail_labels" in i18n


# Vaizdo ir teksto šablonai, kurių sąsajoje neturi būti (naudotojo sprendimas 2026-12-14): taškai
# tarp žodžių, spalvotos kairės kraštinės, rodyklės mygtukuose, pulsuojantys ar švytintys elementai,
# žodžiai „real", „quiet" (LT „realiai", „tikras") ir dviejų žodžių sakiniai. Komentarai netikrinami.
UI_SOURCES = [*HTML_FILES, STATIC / "css" / "theme.css", *_own_modules()]
UI_TEXT_SOURCES = [I18N_JS, APP / "services" / "alert_reader.py"]
SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-ZĄČĘĖĮŠŲŪŽ])")
# Santrumpos su tašku sakinio nebaigia („pvz. Biuro MacBook", „e.g. Run").
ABBREVIATION = re.compile(r"(?i)\b(pvz|pan|kt|val|min|vid|maks|paskut|e\.g|i\.e)\.")


def _without_comments(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".html":
        return re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"(?<![:\"'])//.*$", "", text, flags=re.MULTILINE)


def test_ui_has_no_template_decoration():
    for path in UI_SOURCES:
        code = _without_comments(path)
        assert "·" not in code and " • " not in code, f"{path.name}: taškas tarp žodžių"
        assert not re.search(r"border-left|borderLeft|\bborder-l-", code), f"{path.name}: kairė kraštinė"
        assert not re.search(r"arrow_(forward|back|outward|right_alt)|→|⟶", code), f"{path.name}: rodyklė"
        assert not re.search(r"(?i)instrument serif|auto_awesome|sparkles?|✨|dither|fade-in|scroll-reveal",
                             code), f"{path.name}: dekoratyvinis elementas"
        assert not re.search(r"animate-(pulse|ping|bounce)|@keyframes\s+(pulse|ping|glow)|blur\(|backdrop-filter",
                             code), f"{path.name}: pulsavimas ar švytėjimas"
        assert not re.search(r"(?i)\b(real|really|quiet|quietly)\b|realiai|tikras kompiuteris", code), \
            f"{path.name}: „real/quiet“"


def test_ui_copy_has_no_two_word_sentences():
    for path in UI_TEXT_SOURCES:
        code = _without_comments(path) if path.suffix == ".js" else path.read_text(encoding="utf-8")
        literals = re.findall(r'"((?:[^"\\\n]|\\.)*)"', code)
        if path.suffix == ".py":
            # Ilgi tekstai alert_reader.py sujungti iš kelių eilučių literalų: tikrinamas visas tekstas.
            literals = [" ".join(re.findall(r'"([^"\n]*)"', block))
                        for block in re.findall(r"\((\s*\"[^)]*)\)", code)]
        for literal in literals:
            sentences = [s.strip() for s in SENTENCE_END.split(ABBREVIATION.sub(r"\1", literal)) if s.strip()]
            if len(sentences) < 2:
                continue   # vienas užrašas (pvz. „Įvykių nėra") — ne sakinių seka
            short = [s for s in sentences if s[-1] in ".!?" and len(s.split()) <= 2]
            assert not short, f"{path.name}: {short} in {literal[:80]!r}"
