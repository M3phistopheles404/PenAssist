import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict


class NmapXMLParser:
    def parse(self, xml_file: Path) -> Dict[str, Any]:
        xml_file = Path(xml_file)

        if not xml_file.exists():
            raise FileNotFoundError(
                f"Nmap XML output does not exist: {xml_file}"
            )

        tree = ET.parse(xml_file)
        root = tree.getroot()

        scan_data = {
            "scanner": root.attrib.get("scanner"),
            "arguments": root.attrib.get("args"),
            "start_time": root.attrib.get("startstr"),
            "hosts": []
        }

        for host_element in root.findall("host"):
            host_data = self._parse_host(host_element)
            scan_data["hosts"].append(host_data)

        scan_data["total_hosts"] = len(scan_data["hosts"])
        scan_data["total_open_ports"] = sum(
            len(host["open_ports"])
            for host in scan_data["hosts"]
        )

        return scan_data

    def _parse_host(self, host_element) -> Dict[str, Any]:
        host_data = {
            "status": "unknown",
            "addresses": [],
            "hostnames": [],
            "open_ports": [],
            "os_matches": []
        }

        status_element = host_element.find("status")

        if status_element is not None:
            host_data["status"] = status_element.attrib.get(
                "state",
                "unknown"
            )

        for address_element in host_element.findall("address"):
            host_data["addresses"].append({
                "address": address_element.attrib.get("addr"),
                "type": address_element.attrib.get("addrtype"),
                "vendor": address_element.attrib.get("vendor")
            })

        hostnames_element = host_element.find("hostnames")

        if hostnames_element is not None:
            for hostname_element in hostnames_element.findall("hostname"):
                hostname = hostname_element.attrib.get("name")

                if hostname:
                    host_data["hostnames"].append(hostname)

        ports_element = host_element.find("ports")

        if ports_element is not None:
            for port_element in ports_element.findall("port"):
                state_element = port_element.find("state")

                if state_element is None:
                    continue

                if state_element.attrib.get("state") != "open":
                    continue

                service_element = port_element.find("service")

                port_data = {
                    "protocol": port_element.attrib.get("protocol"),
                    "port": int(port_element.attrib.get("portid", 0)),
                    "state": state_element.attrib.get("state"),
                    "reason": state_element.attrib.get("reason"),
                    "service": None,
                    "product": None,
                    "version": None,
                    "extra_info": None,
                    "cpe": []
                }

                if service_element is not None:
                    port_data["service"] = service_element.attrib.get("name")
                    port_data["product"] = service_element.attrib.get(
                        "product"
                    )
                    port_data["version"] = service_element.attrib.get(
                        "version"
                    )
                    port_data["extra_info"] = service_element.attrib.get(
                        "extrainfo"
                    )

                    for cpe_element in service_element.findall("cpe"):
                        if cpe_element.text:
                            port_data["cpe"].append(cpe_element.text)

                host_data["open_ports"].append(port_data)

        os_element = host_element.find("os")

        if os_element is not None:
            for os_match_element in os_element.findall("osmatch"):
                host_data["os_matches"].append({
                    "name": os_match_element.attrib.get("name"),
                    "accuracy": os_match_element.attrib.get("accuracy")
                })

        return host_data


class ParserFactory:
    @staticmethod
    def get_parser(parser_name: str):
        if parser_name == "nmap_xml":
            return NmapXMLParser()

        raise ValueError(
            f"No parser has been registered for: {parser_name}"
        )
