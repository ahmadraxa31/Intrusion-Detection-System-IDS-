Intrusion detection system:

Project Overview

This is a foundational Network Intrusion Detection System (IDS) built using Python and the Scapy library.
 Rule-Based Network Monitoring, Threat Signatures (Port Sweep, Plaintext Credentials).

Technical Stack
Language: Python 3
Libraries:`scapy` (for packet capture and dissection)
Environment: Visual Studio Code, Linux/macOS (requires root/admin privileges for sniffing).

Features

1.Port Sweep Detection: Identifies a source IP attempting to connect to multiple unique destination ports within a short time frame (`PORT_SWEEP_THRESHOLD` is configurable).
2.Plaintext Credential Sniffing:Detects hardcoded keywords (`password=`, `user=`, etc.) in unencrypted TCP payload data.

Setup and Execution
Prerequisites:
1.  Python 3 installed.
2.  VS Code is set up with the Python extension.
 Installation

1.Clone the repository/Create the project folder:
 
2.Install dependencies:
    ```bash
    pip install -r requirements.txt
    ```

Running the IDS

**NOTE:** Network sniffing requires elevated privileges.

1.  **Modify the interface:** Before running, open `ids_monitor.py` and change the `INTERFACE` variable to your correct network adapter name (e.g., `eth0`, `wlan0`, `en0`).
2.Execute the script (using sudo/admin):
    ```bash
    # Linux/macOS
    sudo python3 ids_monitor.py 
    
    # Windows (run from an Administrator Terminal)
    python ids_monitor.py
    ```

Testing

1.Test Port Sweep: Use a tool like `nmap` (on a safe target you own, like another VM) to perform a quick port scan.
2.Test Credential Sniffing: Access a website that explicitly uses **HTTP** (not HTTPS) and enter text in a login form to generate plaintext traffic.