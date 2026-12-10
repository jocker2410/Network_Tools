#   File:       SSL_Check.py
#   Created by: jocker2410
#   Created:    2023/05/23 14:05:24 by jocker2410
#   Updated:    2024/04/08 09:25:14 by jocker2410

import os, ssl, socket
from datetime import datetime
from colorama import Fore, Style

# --- Configuration -------------------------------------------------------
# The checked hosts are read from the environment so that no target is
# hardcoded in the source code. The default keeps the previous behaviour.
# Comma separated list of hosts whose certificate is inspected.
SSL_CHECK_TARGETS = os.environ.get(
    "SSL_CHECK_TARGETS",
    "eval.testdom.com,sploitus.com,exploit-db.com,vscode.dev,perplexity.ai",
)
# TLS port that is used for the certificate check.
SSL_CHECK_PORT = int(os.environ.get("SSL_CHECK_PORT", "443"))


def target_sites():
    """Return the configured list of hosts as a list of strings."""
    return [site.strip() for site in SSL_CHECK_TARGETS.split(",") if site.strip()]


class GetSSL:
    def __init__(self, websites, port=SSL_CHECK_PORT):
        self.websites = websites
        self.port = port

    def _get_cert_info(self, website):
        try:
            context = ssl.create_default_context()
            conn = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=website)
            conn.connect((website, self.port))
            cert = conn.getpeercert()
            conn.close()
            cert_not_after = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
            exp_days = (cert_not_after - datetime.now()).days
            return cert_not_after, exp_days
        except (ssl.CertificateError, socket.error) as e:
            return None, None

    def _p_green(self, msg):
        print(f"{Fore.GREEN}[+] {msg}{Style.RESET_ALL}")
    def _p_red(self, msg):
        print(f"{Fore.RED}[-] {msg}{Style.RESET_ALL}")
    def _p_yellow(self, msg):
        print(f"{Fore.YELLOW}[!] {msg}{Style.RESET_ALL}")
    def _p_magenta(self, msg):
        print(f"{Fore.MAGENTA}[+] {msg}{Style.RESET_ALL}")

    def check_ssl(self):
        print("")
        for website in self.websites:
            cert_not_after, exp_days = self._get_cert_info(website)
            self._p_magenta(f"Check Site \t-->\t\t{website}")
            if not isinstance(exp_days, int):
                self._p_red(f"Certificate for {website} cannot be verified!")
            elif exp_days > 30:
                self._p_green(f"Valid until:\t\t\t{cert_not_after} ")
                self._p_green(f"Valid for:\t\t\t\t{exp_days} days ")
            elif exp_days > 15:
                self._p_yellow(f"Valid until:\t\t\t{cert_not_after}")
                self._p_yellow(f"Valid for:\t\t\t\t{exp_days} days")
            elif exp_days > 0:
                self._p_red(f"Valid until:\t\t\t{cert_not_after}")
                self._p_red(f"Valid for:\t\t\t\t{exp_days} days")
            else:
                self._p_red(f"Certificate for {website} has expired on {cert_not_after}")
            Style.RESET_ALL
            print()

def clear_screen():
  if os.name == "nt":
    os.system("cls")
  else:
    os.system("clear")

def main():
    websites = target_sites()
    clear_screen()
    ssl_checker = GetSSL(websites)
    ssl_checker.check_ssl()
if __name__ == '__main__':
    main()
