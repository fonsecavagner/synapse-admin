"""Regressão para StreamlitWidgetAlreadyInstantiatedError.

Um script Streamlit não pode gravar em st.session_state[<key>] depois que o widget com
essa key foi criado na mesma execução. A única forma legítima é um callback (on_click /
on_change), que roda antes da montagem dos widgets.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WIDGET_CALLS = (
    "text_input", "text_area", "selectbox", "multiselect", "checkbox", "toggle", "number_input",
    "radio", "slider", "color_picker", "date_input", "time_input", "file_uploader", "select_slider",
    "chat_input", "download_button", "data_editor", "segmented_control",
)
# Callbacks executados pelo Streamlit antes dos widgets (on_click=... em monitoring_ui.py).
ALLOWED = {
    ("monitoring_ui.py", "monitoring_agent_editor_kind_v3"),
    ("monitoring_ui.py", "monitoring_agent_editor_machine_v2"),
}


def _key_pattern(expr: str) -> re.Pattern:
    expr = re.sub(r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", ".*", expr.strip())
    return re.compile("^" + re.escape(expr).replace(re.escape(".*"), ".*").replace(r"\*", ".*") + "$")


def _widget_creations(lines):
    creations = []
    for index, line in enumerate(lines, 1):
        for match in re.finditer(r"\b\w+\.(\w+)\(.*?\bkey=([^,)]+)", line):
            if match.group(1) in WIDGET_CALLS:
                creations.append((index, match.group(2), _key_pattern(match.group(2))))
    for index, line in enumerate(lines):
        match = re.match(r"\s*key=([^,)]+)", line)
        if not match:
            continue
        for back in range(index - 1, max(-1, index - 12), -1):
            call = re.search(r"\b\w+\.(\w+)\(", lines[back])
            if call:
                if call.group(1) in WIDGET_CALLS:
                    creations.append((back + 1, match.group(1), _key_pattern(match.group(1))))
                break
    return creations


def _violations(path: Path):
    lines = path.read_text(encoding="utf-8").splitlines()
    creations = _widget_creations(lines)
    found = []
    for index, line in enumerate(lines, 1):
        if re.search(r"session_state\s*(\.pop\(|\.get\(|\.setdefault\(|\[[^\]]+\]\s*\.(get|pop|update|setdefault))", line):
            continue
        match = re.search(r"session_state\[([^\]]+(?:\[[^\]]*\][^\]]*)*)\]\s*=(?!=)", line)
        if not match:
            continue
        key_expr = match.group(1).strip()
        if (path.name, key_expr.strip('"')) in ALLOWED:
            continue
        for created_line, created_expr, pattern in creations:
            if created_line < index and pattern.match(key_expr):
                found.append((index, key_expr, created_line, created_expr))
                break
    return found


def test_no_session_state_write_after_widget_instantiation():
    problems = []
    for name in ("app.py", "monitoring_ui.py"):
        for line, key_expr, created_line, created_expr in _violations(ROOT / name):
            problems.append(f"{name}:{line} grava session_state[{key_expr}] depois do widget criado em {name}:{created_line} ({created_expr})")
    assert not problems, "\n".join(problems)


def test_reply_send_clears_editor_through_flag():
    source = (ROOT / "app.py").read_text(encoding="utf-8")
    # 1.6.21: o aviso da resposta continua guardado para reaparecer após o st.rerun.
    assert 'if st.session_state.pop(f"ticket_reply_sent_{tid}", False):' in source
    assert "st.session_state[reply_body_key] = \"\"" in source
    assert 'st.session_state[f"ticket_reply_sent_notice_{tid}"] = f"E-mail enviado para' in source
    assert 'st.session_state[f"ticket_comment_notice_{tid}"] = ' in source
