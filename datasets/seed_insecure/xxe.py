# Vulnerable: XML External Entity (XXE) processing
from xml.etree import ElementTree as ET

def parse_xml_input(xml_string):
    """Parse user-supplied XML - VULNERABLE to XXE."""
    root = ET.fromstring(xml_string)
    return {child.tag: child.text for child in root}

def process_xml_file(filepath):
    """Process XML file - VULNERABLE to XXE attacks."""
    tree = ET.parse(filepath)
    root = tree.getroot()
    data = []
    for elem in root.iter():
        data.append({"tag": elem.tag, "text": elem.text})
    return data

def handle_xml_request(raw_xml):
    """Handle XML API request - VULNERABLE to XXE."""
    root = ET.fromstring(raw_xml)
    action = root.find("action").text
    payload = root.find("payload").text
    return {"action": action, "payload": payload}

if __name__ == "__main__":
    xml = "<root><name>test</name></root>"
    print(parse_xml_input(xml))
