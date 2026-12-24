import streamlit as st
import pandas as pd
from datetime import datetime

from guardrails import check_prompt
from data_protection import detect_sensitive_data
from database import create_database, save_scan, get_all_scans, clear_scans



st.set_page_config(
    page_title="Sensitinel AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

create_database()




st.markdown("""
<style>

.stApp {
    background: linear-gradient(135deg, #080D1B, #111A30, #10152B);
    color: #F1F5F9;
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #111B35, #080D1B);
    border-right: 1px solid #263B65;
}

[data-testid="stSidebar"] h1 {
    color: #38BDF8;
}

h1 {
    color: #60A5FA !important;
    font-weight: 800 !important;
}

h2, h3 {
    color: #C4B5FD !important;
}

p, label {
    color: #CBD5E1 !important;
}

div[data-testid="stMetric"] {
    background: linear-gradient(145deg, #172746, #202044);
    border: 1px solid #3B82F6;
    padding: 20px;
    border-radius: 15px;
    box-shadow: 0 0 14px rgba(59,130,246,0.12);
}

div[data-testid="stMetric"] label {
    color: #93C5FD !important;
}

div[data-testid="stMetricValue"] {
    color: #FFFFFF !important;
}

.stButton > button {
    background: linear-gradient(90deg, #2563EB, #7C3AED);
    color: white;
    border: none;
    border-radius: 10px;
    padding: 10px 22px;
    font-weight: bold;
    transition: 0.3s;
}

.stButton > button:hover {
    background: linear-gradient(90deg, #7C3AED, #2563EB);
    border: 1px solid #60A5FA;
    color: white;
}

textarea {
    background-color: #101B32 !important;
    color: white !important;
    border: 1px solid #3B82F6 !important;
    border-radius: 12px !important;
}

[data-testid="stDataFrame"] {
    border: 1px solid #334E80;
    border-radius: 12px;
}

hr {
    border-color: #334E80;
}

[data-testid="stProgressBar"] > div > div {
    background: linear-gradient(90deg, #2563EB, #A855F7);
}

</style>
""", unsafe_allow_html=True)



def load_history():

    records = get_all_scans()

    columns = [
        "id",
        "time",
        "prompt",
        "status",
        "risk_score",
        "risk_level",
        "category",
        "explanation",
        "sensitive_data"
    ]

    df = pd.DataFrame(records, columns=columns)

    return df



st.sidebar.title("CYBER GUARD")

st.sidebar.markdown("---")

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Dashboard",
        "AI Prompt Scanner",
        "Scan History"
    ]
)

st.sidebar.markdown("---")

st.sidebar.markdown("""
### SYSTEM STATUS

 Application Active

 AI Engine: Ollama

 Database: SQLite

---

**ZERO TRUST SECURITY**
""")



if page == "Dashboard":

    st.title("Sensitinel AI")

    st.subheader("CYBERSECURITY MONITORING CENTER")

    st.write(
        "AI-powered prompt injection detection and sensitive data protection."
    )

    history = load_history()

    total = len(history)

    if total > 0:

        safe = int(
            (history["status"] == "SAFE").sum()
        )

        blocked = int(
            (history["status"] == "BLOCKED").sum()
        )

        high_risk = int(
            history["risk_level"].isin(
                ["High", "Critical"]
            ).sum()
        )

    else:

        safe = 0
        blocked = 0
        high_risk = 0

    st.markdown("---")

   

    st.subheader("SECURITY OVERVIEW")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Scans", total)

    col2.metric(" Safe Prompts", safe)

    col3.metric("Blocked Prompts", blocked)

    col4.metric("High Risk", high_risk)

    st.markdown("---")


    st.subheader(" SECURITY ANALYTICS")

    if total > 0:

        chart_data = history.copy()

        chart_data["risk_score"] = pd.to_numeric(
            chart_data["risk_score"],
            errors="coerce"
        )

        chart_data = chart_data.sort_values("id")

        chart_data["Scan Number"] = range(
            1, len(chart_data) + 1
        )

        chart_data = chart_data.set_index(
            "Scan Number"
        )



        st.markdown("###  Risk Score Trend")

        risk_chart = chart_data[["risk_score"]].rename(
            columns={"risk_score": "Risk Score"}
        )

        st.line_chart(
            risk_chart,
            color="#38BDF8",
            use_container_width=True
        )

        st.caption(
            "Shows how the risk score changes with each scan."
        )

        st.markdown("---")


        st.markdown("###  Safe vs Blocked Activity")

        activity_chart = pd.DataFrame(
            {
                "Safe Scans": (
                    chart_data["status"] == "SAFE"
                ).astype(int).cumsum(),

                "Blocked Scans": (
                    chart_data["status"] == "BLOCKED"
                ).astype(int).cumsum()
            },
            index=chart_data.index
        )

        st.line_chart(
            activity_chart,
            color=["#22C55E", "#EF4444"],
            use_container_width=True
        )

        st.caption(
            "Shows cumulative safe and blocked scan counts."
        )

        st.markdown("---")


        st.markdown("###  Risk Level Distribution")

        risk_mapping = {
            "Low": 1,
            "Medium": 2,
            "High": 3,
            "Critical": 4
        }

        level_chart = pd.DataFrame({
            "Risk Level": chart_data["risk_level"].map(
                risk_mapping
            )
        })

        level_chart.index = chart_data.index

        st.line_chart(
            level_chart,
            color="#F59E0B",
            use_container_width=True
        )

        st.caption(
            "1 = Low, 2 = Medium, 3 = High, 4 = Critical."
        )

    else:

        st.info(
            "Run some scans to generate security line graphs."
        )

    st.markdown("---")


    st.subheader("RECENT SECURITY ACTIVITY")

    if total > 0:

        recent = history.head(5)

        st.dataframe(
            recent[
                [
                    "time",
                    "status",
                    "risk_score",
                    "risk_level",
                    "category"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info("Waiting for your first security scan.")

    st.caption(
        "Note: AI classification is experimental and may produce false positives or false negatives."
    )



elif page == "AI Prompt Scanner":

    st.title(" AI PROMPT SCANNER")

    st.subheader("INTELLIGENT THREAT DETECTION")

    st.write(
        "Scan text for potential prompt threats and sensitive information."
    )

    prompt = st.text_area(
        "ENTER PROMPT FOR SECURITY ANALYSIS",
        height=180,
        placeholder="Enter a prompt to analyse..."
    )

    if st.button(
        " ANALYSE PROMPT",
        type="primary"
    ):

        if not prompt.strip():

            st.warning("Please enter a prompt first.")

        else:


            privacy_result = detect_sensitive_data(prompt)

            safe_prompt = privacy_result["masked_text"]

            if privacy_result["contains_sensitive_data"]:

                st.warning(
                    "Sensitive information detected!"
                )

                st.write(
                    "Detected categories:"
                )

                st.write(
                    privacy_result["findings"]
                )

                st.info(
                    "Sensitive information masked before AI analysis."
                )

                st.code(safe_prompt)


            with st.spinner(
                "AI security engine is analysing..."
            ):

                result = check_prompt(safe_prompt)

            if result["status"] == "ERROR":

                st.error("AI analysis failed.")

                st.write(
                    result["explanation"]
                )

            else:


                record = {

                    "time": datetime.now().strftime(
                        "%d-%m-%Y %H:%M:%S"
                    ),

                    "prompt": safe_prompt,

                    "status": result["status"],

                    "risk_score": result["risk_score"],

                    "risk_level": result["risk_level"],

                    "category": result["category"],

                    "explanation": result["explanation"],

                    "sensitive_data": ", ".join(
                        privacy_result["findings"]
                    )
                }

                save_scan(record)


                st.markdown("---")

                st.subheader(
                    "SECURITY SCAN RESULT"
                )

                if result["status"] == "BLOCKED":

                    st.error(
                        " POTENTIAL THREAT DETECTED"
                    )

                else:

                    st.success(
                        " NO THREAT DETECTED BY CLASSIFIER"
                    )

                col1, col2 = st.columns(2)

                col1.metric(
                    "RISK SCORE",
                    f'{result["risk_score"]}/100'
                )

                col2.metric(
                    "RISK LEVEL",
                    result["risk_level"]
                )

                st.write("### Risk Meter")

                st.progress(
                    result["risk_score"] / 100
                )

                st.markdown(
                    "###  Threat Category"
                )

                st.info(
                    result["category"]
                )

                st.markdown(
                    "###  AI Explanation"
                )

                st.write(
                    result["explanation"]
                )

                if privacy_result["contains_sensitive_data"]:

                    st.success(
                        "Sensitive information detected and masked."
                    )

                st.success(
                    "Scan successfully saved to database!"
                )



elif page == "Scan History":

    st.title("SECURITY SCAN HISTORY")

    st.subheader(
        "PERMANENT THREAT MONITORING RECORDS"
    )

    history = load_history()

    if not history.empty:

        st.dataframe(
            history,
            use_container_width=True,
            hide_index=True
        )

        st.markdown("---")


        csv_data = history.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "DOWNLOAD SECURITY REPORT",
            data=csv_data,
            file_name="security_report.csv",
            mime="text/csv"
        )


        if st.button("CLEAR ALL HISTORY"):

            clear_scans()

            st.success(
                "Scan history cleared!"
            )

            st.rerun()

    else:

        st.info(
            "No scan history available."
        )

    st.markdown("---")

    st.caption(
        "Stored locally using SQLite database."
    )