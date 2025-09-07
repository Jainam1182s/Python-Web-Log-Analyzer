# parser.py
import re
import pandas as pd

# Regex for the Common Log Format (CLF)
log_pattern = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>.*?)\] "(?P<request>.*?)" (?P<status>\d{3}) (?P<size>\S+)'
)

def parse_log_line(line):
    """Parses a single log line and returns a dictionary of extracted fields."""
    match = log_pattern.match(line)
    if match:
        return match.groupdict()
    return None

def parse_log_file(filepath):
    """Parses a log file and returns a pandas DataFrame."""
    records = []
    with open(filepath, 'r') as f:
        for line in f:
            record = parse_log_line(line)
            if record:
                records.append(record)
    
    if not records:
        return pd.DataFrame()

    df = pd.DataFrame(records)
    
    # --- Data Cleaning and Type Conversion ---
    # Convert timestamp to datetime objects
    df['timestamp'] = pd.to_datetime(df['timestamp'], format='%d/%b/%Y:%H:%M:%S %z', errors='coerce')
    
    # Convert status and size to numeric types
    df['status'] = pd.to_numeric(df['status'], errors='coerce')
    df['size'] = pd.to_numeric(df['size'], errors='coerce').fillna(0) # Fill non-numeric sizes with 0
    
    # Extract request method and URL from the request string
    df[['method', 'url', 'protocol']] = df['request'].str.split(' ', n=2, expand=True)

    return df

if __name__ == '__main__':
    # This block allows you to test the parser directly
    log_df = parse_log_file('data/access.log')
    if not log_df.empty:
        print("Log file parsed successfully!")
        print(log_df.head())
        print("\nData Types:")
        print(log_df.info())
    else:
        print("Could not parse log file or file is empty.")