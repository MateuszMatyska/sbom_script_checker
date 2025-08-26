import json
from collections import Counter

def read_data(file_path):
    try:
        with open(file_path, 'r') as file:
            data = json.load(file)
        return data
    except FileNotFoundError:
        print(f"Error: The file '{file_path}' was not found.")
        return None
    except json.JSONDecodeError:
        print(f"Error: The file '{file_path}' is not a valid JSON file.")
        return None

def save_to_json_file(data_array, filename):
    try:
        with open(filename, 'w') as f:
            json.dump(data_array, f, indent=4)
    except Exception as e:
        print(f"An error occurred while saving the file: {e}")

def get_license_name(licenses):
    if licenses == None:
        return "None"
    else:
        licenses_name_array = []
        for item in licenses:
            if 'license' in item and isinstance(item['license'], dict):
                licenses_name_array.append(item['license'].get('id', 'N/A'))

            if 'expression' in item:
                licenses_name_array.append(item.get('expression', 'N/A'))
            
            return ', '.join(licenses_name_array)

def check_licenses(licenses):
    allowed_licenses=("MIT", "BSD-3-Clause", "Apache-2.0", "ISC", "Python-2.0", "BSD-2-Clause", "CC-BY-4.0", "BlueOak-1.0.0", "0BSD")
    forbidden = []
    for itm in licenses:
        if itm['license'] != 'None' and itm['license'] != 'Unlicense' and itm['license'] != 'N/A':
            if not any(allowed in itm['license'] for allowed in allowed_licenses):
                forbidden.append(itm)
    
    return forbidden
    
def format_syft_data(data):
    packages = data.get('components', [])
    
    total_packages = len(packages)

    package_types = [{"name": pkg.get('name'), "license": get_license_name(pkg.get('licenses'))} for pkg in packages]
    
    return total_packages, package_types

def serialize_grype_data(grype_data):
    matches = grype_data.get('matches', [])
    serialized_data = []

    for match in matches:
        package_name = match.get('artifact', {}).get('name', 'N/A')
        vulnerability_id = match.get('vulnerability', {}).get('id', 'N/A')
        vulnerability_severity = match.get('vulnerability', {}).get('severity', 'N/A')
        serialized_data.append({
            'name': package_name,
            'vulnerability_id': vulnerability_id,
            'severity': vulnerability_severity
        })
    
    severity_order = {
        "Critical": 0,
        "High": 1,
        "Medium": 2,
        "Low": 3,
        "Negligible": 4,
        "Unknown": 5,
        "N/A": 6
    }

    sorted_data = sorted(
        serialized_data,
        key=lambda x: severity_order.get(x['severity'], 99)
    )

    return sorted_data

def display_data(data):
    for item in data:
        print(item)

def main():
    licenses_data = read_data('./syft_licenses.json')
    total_packages, package_types = format_syft_data(licenses_data)
    print('Total packages:', total_packages)
    checked_licenses = check_licenses(package_types)
    display_data(checked_licenses)
    save_to_json_file(checked_licenses,'licenses.json')

    grype_data = read_data('./grype_sbom.json')
    grype = serialize_grype_data(grype_data)
    display_data(grype)
    save_to_json_file(grype,'grype.json')

if __name__ == "__main__":
    main()