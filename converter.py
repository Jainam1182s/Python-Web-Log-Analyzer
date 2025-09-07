# converter.py
import re
import datetime
import argparse # Import the argparse library

def convert_system_log_to_clf(input_file, output_file):
    """
    Parses a custom system log and converts it to the Common Log Format (CLF).
    """
    # Regex to capture the main components of a line from your log file.
    # Groups: 1=Date, 2=Time, 3=LogLevel, 4=Component, 5=Message
    log_pattern = re.compile(r'(\d{2}/\d{2})\s(\d{2}:\d{2}:\d{2})\s+([A-Z]+)\s+:([.\w]+):\s(.*)')
    
    # Regex to find an IP address within a string.
    ip_pattern = re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')

    # --- Mapping Dictionaries ---
    status_map = {
        'INFO': 200, 'TRACE': 100, 'EVENT': 202,
        'WARNING': 400, 'PROTERR': 500
    }
    
    month_map = {
        '01': 'Jan', '02': 'Feb', '03': 'Mar', '04': 'Apr', '05': 'May', '06': 'Jun', 
        '07': 'Jul', '08': 'Aug', '09': 'Sep', '10': 'Oct', '11': 'Nov', '12': 'Dec'
    }

    print(f"Starting conversion of '{input_file}'...")
    
    try:
        converted_lines = 0
        with open(input_file, 'r') as infile, open(output_file, 'w') as outfile:
            for line in infile:
                line = line.strip()
                if not line:
                    continue

                match = log_pattern.match(line)
                if not match:
                    continue
                
                date_str, time_str, log_level, component, message = match.groups()
                
                ip_match = ip_pattern.search(message)
                ip_address = ip_match.group(0) if ip_match else '127.0.0.1'
                
                month_num, day = date_str.split('/')
                month_abbr = month_map.get(month_num, 'N/A')
                # ASSUMPTION: Current year is 2025
                year = datetime.datetime.now().year
                timestamp = f"[{day}/{month_abbr}/{year}:{time_str} +0530]"

                url_path = component.lstrip('.')
                request = f'"{log_level} /{url_path} HTTP/1.1"'
                
                status_code = status_map.get(log_level, 500)
                
                size = len(line)

                clf_line = f'{ip_address} - - {timestamp} {request} {status_code} {size}'
                outfile.write(clf_line + '\n')
                converted_lines += 1

        print(f"✅ Conversion complete! Wrote {converted_lines} lines to '{output_file}'.")

    except FileNotFoundError:
        print(f"❌ ERROR: The input file '{input_file}' was not found.")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")


# --- Main execution block ---
if __name__ == '__main__':
    # 1. Set up the argument parser
    parser = argparse.ArgumentParser(
        description="Convert a system log file to the Common Log Format (CLF)."
    )
    
    # 2. Add arguments for input and output files
    parser.add_argument("input_file", help="The path to the source system log file.")
    parser.add_argument("output_file", help="The path where the converted CLF log file will be saved.")
    
    # 3. Parse the arguments provided by the user from the command line
    args = parser.parse_args()
    
    # 4. Run the conversion function with the user-specified file paths
    convert_system_log_to_clf(args.input_file, args.output_file)