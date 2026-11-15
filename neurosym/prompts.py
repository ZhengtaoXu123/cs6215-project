"""Versioned prompt templates in prompts/<name>.md.

File format:
    ### SYSTEM
    ...text...
    ### USER
    ...text with {{placeholders}}...
`{{name}}` placeholders (double braces, so Java code braces are safe).
"""
import pathlib
import re

PROMPTS = pathlib.Path(__file__).resolve().parent.parent / "prompts"


def load(name: str):
    text = (PROMPTS / f"{name}.md").read_text()
    m = re.match(r"\s*### SYSTEM\s*\n(.*?)\n### USER\s*\n(.*)\Z", text, flags=re.S)
    if not m:
        raise ValueError(f"prompt {name}: expected '### SYSTEM' and '### USER' sections")
    return m.group(1).strip(), m.group(2).strip()


def render(template: str, **kw) -> str:
    def sub(m):
        key = m.group(1)
        if key not in kw:
            raise KeyError(f"missing prompt variable {key}")
        return str(kw[key])
    return re.sub(r"\{\{(\w+)\}\}", sub, template)


def messages(name: str, **kw):
    system, user = load(name)
    return [{"role": "system", "content": render(system, **kw)},
            {"role": "user", "content": render(user, **kw)}]
