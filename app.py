# app.py
import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

# Import our custom modules
from parser import parse_log_file
from analyzer import (
    get_basic_metrics, 
    get_top_n, 
    get_status_code_distribution, 
    get_traffic_over_time
)

# --- Streamlit Page Configuration ---
st.set_page_config(page_title="Web Log Analyzer", layout="wide")
st.title("🚀 Web Log Analyzer")

# --- File Uploader ---
st.sidebar.header("Upload Log File")
uploaded_file = st.sidebar.file_uploader("Choose an access.log file", type=['log'])

if uploaded_file is not None:
    # To read file as string
    with open("data/uploaded_log.log", "wb") as f:
        f.write(uploaded_file.getbuffer())
    
    # Parse the uploaded log file
    df = parse_log_file("data/uploaded_log.log")

    if df.empty:
        st.error("The uploaded log file is empty or in an unrecognized format.")
    else:
        st.success("Log file successfully parsed!")
        st.dataframe(df.head())

        # --- Analysis and Visualization ---
        st.header("📊 Dashboard")

        # Basic Metrics
        total_requests, unique_visitors = get_basic_metrics(df)
        col1, col2 = st.columns(2)
        col1.metric("Total Requests", total_requests)
        col2.metric("Unique Visitors", unique_visitors)
        
        # Top Requested URLs and Visitors
        col1, col2 = st.columns(2)
        with col1:
            st.subheader("Top 10 Requested URLs")
            top_urls = get_top_n(df, 'url', 10)
            st.dataframe(top_urls)
        
        with col2:
            st.subheader("Top 10 Visitors (IPs)")
            top_ips = get_top_n(df, 'ip', 10)
            st.dataframe(top_ips)
        
        # Status Code Distribution
        st.subheader("HTTP Status Code Distribution")
        status_codes = get_status_code_distribution(df)
        fig, ax = plt.subplots()
        sns.barplot(x=status_codes.index, y=status_codes.values, ax=ax)
        ax.set_title("Status Code Distribution")
        ax.set_xlabel("Status Code")
        ax.set_ylabel("Count")
        st.pyplot(fig)

        # Traffic Over Time
        st.subheader("Traffic Over Time (by hour)")
        traffic = get_traffic_over_time(df, freq='H')
        if not traffic.empty:
            fig, ax = plt.subplots(figsize=(12, 6))
            traffic.plot(kind='line', ax=ax)
            ax.set_title("Requests per Hour")
            ax.set_xlabel("Time")
            ax.set_ylabel("Number of Requests")
            st.pyplot(fig)
        else:
            st.warning("Not enough data to plot traffic over time.")

else:
    st.info("Please upload a log file to begin analysis.")