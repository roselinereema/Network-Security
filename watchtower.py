#!/usr/bin/env python

import sys
import signal
import json
import requests
from scapy.all import *
import argparse
import csv

# Fix encoding (Windows)
sys.stdout.reconfigure(encoding='utf-8')

# ---------------- ARGUMENTS ----------------
parser = argparse.ArgumentParser(description="WatchTower - Detect Rogue APs", prog='watchtower')
parser.add_argument('adapter', help='Wi-Fi adapter name (example: Wi-Fi)')
args = parser.parse_args()

# ---------------- GLOBAL ----------------
aps = set()
macVendors = {}

# ---------------- LOAD CONFIG ----------------
with open('config.json') as f:
    config = json.load(f)

# ---------------- LOAD OUI ----------------
with open('oui.csv', encoding='utf-8', errors='ignore') as csvfile:
    reader = csv.reader(csvfile)
    for row in reader:
        if len(row) >= 3:
            macVendors[row[1]] = row[2]

# ---------------- FUNCTIONS ----------------

def sendSlackNotification(message):
    try:
        requests.post(config.get('slackWebhook', ''), json={"text": message})
    except:
        pass


def is_legitimate_ap(bssid):
    if not config.get("macs"):
        return False
    return bssid.upper() in config["macs"]


def sniffAP(pkt):
    if pkt.haslayer(Dot11):
        try:
            print("Packet detected")  # DEBUG LINE

            # Get BSSID safely
            bssid = pkt[Dot11].addr3
            if bssid is None:
                return
            bssid = bssid.upper()

            # Get SSID safely
            if pkt.haslayer(Dot11Elt):
                ssid = pkt[Dot11Elt].info.decode('utf-8', errors='ignore')
                if ssid == "":
                    ssid = "Hidden"
            else:
                ssid = "Hidden"

            # Get signal safely
            signal_strength = getattr(pkt[RadioTap], 'dBm_AntSignal', 'N/A')

            # Filter logic
            if config.get("ssid", "") == "" or ssid == config.get("ssid"):

                if bssid not in aps:
                    aps.add(bssid)

                    if is_legitimate_ap(bssid):
                        print(f"[GOOD AP] SSID: {ssid} | MAC: {bssid} | Signal: {signal_strength}")
                    else:
                        vendor = macVendors.get(bssid[0:8].replace(':', ''), "Unknown")

                        print(f"[ROGUE AP ⚠️] SSID: {ssid} | MAC: {bssid} | Signal: {signal_strength}")
                        print(f"   Vendor: {vendor}")

                        if config.get("sendSlackNotify"):
                            sendSlackNotification(
                                f"⚠️ Rogue AP Detected!\nSSID: {ssid}\nMAC: {bssid}"
                            )

        except:
            pass


def stop_handler(sig, frame):
    print("\nStopping scan...")
    sys.exit(0)


# ---------------- MAIN ----------------
if __name__ == "__main__":

    print("[*] WatchTower Started...\n")
    print("[*] Scanning Wi-Fi networks...\n")

    signal.signal(signal.SIGINT, stop_handler)

    sniff(iface=args.adapter, prn=sniffAP, store=0)