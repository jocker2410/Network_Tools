import os
import requests, json
from colorama import Fore, Style

# --- Configuration -------------------------------------------------------
# Every target is read from the environment so that no third-party host is
# baked into the source code. The defaults keep the script runnable out of
# the box (see README.md for the full list).
# Site that is requested through the Tor proxy.
PROXY_TARGET_URL = os.environ.get("PROXY_TARGET_URL", "http://example.com")
# SOCKS5 proxy of the local Tor daemon (Tor listens on port 9050 by default).
TOR_PROXY_URL = os.environ.get("TOR_PROXY_URL", "socks5://127.0.0.1:9050")
# Public endpoint used to display the current public IP address.
TOR_IP_CHECK_URL = os.environ.get("TOR_IP_CHECK_URL", "http://httpbin.org/ip")

url = PROXY_TARGET_URL


def get_tor_session():
    session = requests.session()
    # for tor i use 9050 port
    session.proxies = {'http':  TOR_PROXY_URL,
                       'https': TOR_PROXY_URL}
    return session
def try_Tor(session):
    # curent ip
    ip_check = TOR_IP_CHECK_URL
    ori_ip = json.loads(requests.get(ip_check).text)
    print(Fore.GREEN + f"[+] Curent IP: {ori_ip['origin']}")
    # tor ip
    tor_ip = json.loads(session.get(ip_check).text)
    print(Fore.GREEN + f"[+] Tor service is up\n[+] Tor IP: {tor_ip['origin']}")

def req_site(session, url):
    data = session.get(url)
    print(data.text)

def main():

    # print hidden ip
    #try_Tor(get_tor_session())

    req_site(get_tor_session(), url)
    print(Style.RESET_ALL + "down")
    #print(session.get(url).text)


if __name__ =='__main__':
    main()
