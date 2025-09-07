# analyzer.py
import pandas as pd

def get_basic_metrics(df):
    """Calculates total requests and unique visitors."""
    total_requests = len(df)
    unique_visitors = df['ip'].nunique()
    return total_requests, unique_visitors

def get_top_n(df, column, n=10):
    """Gets the top N most frequent items in a column."""
    return df[column].value_counts().head(n)

def get_status_code_distribution(df):
    """Calculates the distribution of HTTP status codes."""
    return df['status'].value_counts()

def get_traffic_over_time(df, freq='H'):
    """Analyzes traffic over time by resampling the timestamp."""
    # Set timestamp as the index for time-series analysis
    df.set_index('timestamp', inplace=True)
    # Resample by the given frequency (H=hour, D=day) and count requests
    traffic = df.resample(freq).size()
    # Reset index so timestamp is a column again for plotting
    df.reset_index(inplace=True)
    return traffic

if __name__ == '__main__':
    # This block allows you to test the analyzer directly
    from parser import parse_log_file
    
    log_df = parse_log_file('data/access.log')
    if not log_df.empty:
        print("--- Basic Metrics ---")
        total, unique = get_basic_metrics(log_df)
        print(f"Total Requests: {total}")
        print(f"Unique Visitors: {unique}")

        print("\n--- Top 10 URLs ---")
        print(get_top_n(log_df, 'url'))

        print("\n--- Status Code Distribution ---")
        print(get_status_code_distribution(log_df))
    else:
        print("DataFrame is empty. Analysis cannot be performed.")