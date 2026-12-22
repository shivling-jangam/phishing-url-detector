"""Streamlit dashboard: python -m streamlit run dashboard/app.py"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from app import db  # noqa: E402
from app.analyzer import analyze_urls  # noqa: E402
from app.cli import read_urls  # noqa: E402

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "urls.txt"

st.set_page_config(page_title="Phishing URL Detector", layout="wide")
st.title("Phishing URL Detector")
st.caption("Heuristic scoring only. URLs are analysed as text and never visited. Results are for review, not proof.")

source = st.radio("URL source", ["Sample URLs", "Paste URLs"], horizontal=True)
default = "\n".join(read_urls(SAMPLE)) if source == "Sample URLs" else ""
raw = st.text_area("One URL per line (max 100)", value=default, height=180, key=f"urls-{source}")
urls = [line.strip() for line in raw.splitlines() if line.strip()][:100]

if urls:
    report = analyze_urls(urls)
    done = [r for r in report["results"] if r["status"] == "completed"]
    cols = st.columns(3)
    cols[0].metric("URLs scanned", len(urls))
    cols[1].metric("Flagged", report["flagged"])
    cols[2].metric("Highest score", report["highest_score"])

    table = pd.DataFrame([{"score": r["score"], "verdict": r["verdict"], "url": r["url_defanged"],
                           "signals": ", ".join(s["id"] for s in r["signals"])} for r in done])
    if not table.empty:
        st.dataframe(table, use_container_width=True, hide_index=True)
        st.bar_chart(table.set_index("url")["score"])
        for r in done:
            if r["signals"]:
                with st.expander(f"{r['score']} - {r['url_defanged']}"):
                    for s in r["signals"]:
                        st.write(f"**{s['id']}** (+{s['points']}): {s['detail']}")
    if len(done) < len(urls):
        st.warning(f"{len(urls) - len(done)} input(s) could not be analysed.")
    if st.button("Save results to the database"):
        st.success(f"Saved {len(db.save_scans(report['results']))} result(s).")
else:
    st.info("Paste at least one URL to begin.")

st.subheader("Stored scans and top hosts")
left, right = st.columns(2)
left.dataframe(pd.DataFrame(db.list_scans(20)), use_container_width=True, hide_index=True)
right.dataframe(pd.DataFrame(db.top_hosts(10)), use_container_width=True, hide_index=True)
