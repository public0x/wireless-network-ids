# 📡 Wireless Network Intrusion Detection System (WNIDS)

A **passive 802.11 wireless monitoring prototype** built in Python using **Scapy** and **Tkinter** to flag:
- **Deauthentication attacks**
- **Rogue Access Points (Evil Twin attacks)**

This project was developed as part of the **COS 0642 Wireless Network Security** course at **German-Malaysian Institute**.

---

## 🚀 Features
- Real-time packet sniffing for IEEE 802.11 management frames.
- **Deauthentication frame detection** (⚠️ red alerts; an alert is an indicator, not proof of an attack).
- **Possible rogue AP detection** via a trusted SSID/BSSID mismatch (❗ orange alerts).
- **Unknown AP detection** for beacon SSIDs not in the trusted list (❓ purple alerts).
- Add and manage **trusted access points** via GUI.
- Color-coded live alerts with timestamps.
- One-click **Start/Stop monitoring** and **Clear alerts**.

---

## 🛠 Tools & Technologies
- **Python 3** — Scapy, Tkinter, Threading, Regex
- **Linux (Kali recommended)** — For packet capture
- **Alfa AWUS036NHA** wireless adapter (or similar with monitor mode)
- **Aircrack-ng Suite** — For attack simulation
- **iwconfig** — For checking monitor mode

---

## 📦 Installation
### 1. Clone the Repository
```bash
git clone https://github.com/public0x/wireless-network-ids.git
cd wireless-network-ids
```

### 2. Install Dependencies
```bash
sudo apt update
sudo apt install python3-pip
python3 -m pip install -r requirements.txt
```
---

## ▶️ Usage
- Enable Monitor Mode on your wireless adapter:
```bash
sudo airmon-ng start wlan0
```
Example output might create *wlan0mon*.

- Run the IDS:
```bash
sudo -E python3 wnids.py
```
Select your interface (e.g., wlan0mon) in the GUI and click Start Monitoring.

---

## ⚠️ Scope and limitations

This is an educational monitoring prototype, not a certified IDS. It observes wireless management frames available to the selected adapter and may produce false positives or miss activity due to adapter, driver, channel, and capture limitations. A deauthentication frame alone does not establish malicious intent.

Only monitor networks and radio environments you own or have explicit permission to assess.

## 🧪 Testing the IDS
- Simulating a Deauthentication Attack
```bash
sudo aireplay-ng --deauth 10 -a <BSSID> wlan0mon
```
- Simulating a Rogue Access Point
```bash
airbase-ng -e "YourSSID" -c 6 wlan0mon
```

---

## 📷 Screenshots
| Feature | Screenshot |
|---------|------------|
| **Main GUI** | ![GUI](https://raw.githubusercontent.com/public0x/wireless-network-ids/main/screenshots/main_gui.png) |
| **Deauth Detection** | ![Deauth Alert](https://raw.githubusercontent.com/public0x/wireless-network-ids/main/screenshots/deauth_alert.png) |
| **Rogue AP Detection** | ![Rogue AP](https://raw.githubusercontent.com/public0x/wireless-network-ids/main/screenshots/rogue_ap.png) |
	
---

## 📜 Licensing status

An MIT licence has been discussed among contributors, but this repository does not currently contain a LICENSE file. Before publishing a licence, confirm that all copyright holders and any relevant institution have authorised the project to be released under those terms. Until a licence is added by the rights holders, do not assume permission to reuse, modify, or redistribute this code.

## 👨‍💻 Authors

Public0x
