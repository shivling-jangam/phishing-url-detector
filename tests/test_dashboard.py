from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def test_sample_renders_and_saves():
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert not at.exception and [m.value for m in at.metric] == ["10", "5", "65"]
    at.button[0].click().run()
    assert not at.exception and "Saved 10" in at.success[0].value


def test_paste_mode_empty_and_invalid():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.radio[0].set_value("Paste URLs").run()
    assert not at.exception and "begin" in at.info[0].value
    at.text_area[0].set_value("http://").run()
    assert not at.exception and "could not be analysed" in at.warning[0].value
