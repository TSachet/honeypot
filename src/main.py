import functools
import os
import signal
import sys
import threading
import time

from src.core import config
from src.core.multiplexeur import demarrer_multiplexeur
from src.core.serveur import attendre_demarrage
from src.services.honeypot_generique import SERVICES_TEXTE, demarrer_service_texte, traiter_client_texte
from src.services.honeypot_http import demarrer_honeypot_http, traiter_client_http
from src.services.honeypot_ssh import demarrer_honeypot_ssh, traiter_client_ssh
from src.services.honeypot_ftp import demarrer_honeypot_ftp, traiter_client_ftp
from src.services.honeypot_redis import demarrer_honeypot_redis, traiter_client_redis
from src.services.honeypot_mysql import demarrer_honeypot_mysql, traiter_client_mysql


def construire_handlers():
    #table de routage du multiplexeur : nom de protocole détecté -> fonction(client, adresse)
    handlers = {
        "HTTP": traiter_client_http,
        "SSH": traiter_client_ssh,
        "FTP": traiter_client_ftp,
        "REDIS": traiter_client_redis,
        "MYSQL": traiter_client_mysql,
    }
    #les protocoles génériques (telnet, smtp, pop3, ldap, rdp, postgresql) partagent le même handler
    for nom_service in SERVICES_TEXTE:
        handlers.setdefault(nom_service, functools.partial(traiter_client_texte, nom_service=nom_service))
    return handlers


def lancer(nom, cible, **kwargs):
    threading.Thread(target=cible, kwargs=kwargs, daemon=True, name=nom).start()
    return nom


def main():
    #charge le .env (ports, chemins...) s'il existe
    config.charger_env()
    hote = config.hote_ecoute()

    print("=== DÉMARRAGE DU HONEYPOT ===", flush=True)
    services = []

    #1. modules à moyenne interaction, chacun dans son thread
    services.append(lancer("HTTP", demarrer_honeypot_http, hote=hote, port=config.port_service("HTTP")))
    services.append(lancer("SSH", demarrer_honeypot_ssh, hote=hote, port=config.port_service("SSH")))
    services.append(lancer("FTP", demarrer_honeypot_ftp, hote=hote, port=config.port_service("FTP")))
    services.append(lancer("REDIS", demarrer_honeypot_redis, hote=hote, port=config.port_service("REDIS")))
    services.append(lancer("MYSQL", demarrer_honeypot_mysql, hote=hote, port=config.port_service("MYSQL")))

    #2. modules génériques (Telnet, SMTP, POP3, LDAP, RDP, PostgreSQL)
    for nom_service, infos in SERVICES_TEXTE.items():
        services.append(lancer(nom_service, demarrer_service_texte, nom_service=nom_service, hote=hote,
                               port=config.port_service(nom_service, infos["port"])))

    #3. multiplexeur (payload detection) : un port unique qui devine le protocole et aiguille vers le bon leurre
    if config.option_active("MUX_ENABLED", True):
        services.append(lancer(
            "MUX", demarrer_multiplexeur,
            handlers=construire_handlers(),
            hote=hote,
            port=config.port_service("MUX"),
            defaut=os.getenv("MUX_DEFAUT", "FTP").upper(),
            delai_detection=float(os.getenv("MUX_DELAI", "2.0")),
        ))

    #on vérifie VRAIMENT que chaque port est ouvert avant d'annoncer que tout va bien
    echecs = attendre_demarrage(services)
    if echecs:
        for nom, erreur in echecs.items():
            print(f"[!] {nom} n'a pas pu démarrer : {erreur}", flush=True)
        print("[-] Arrêt : libérez les ports ci-dessus ou changez-les dans le .env", flush=True)
        sys.exit(1)
    print(f"[+] Tous les modules sont opérationnels ! ({len(services)} services)", flush=True)

    #docker stop envoie SIGTERM : on le traite comme un ctrl+c pour s'arrêter proprement
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    try:
        while True:
            time.sleep(1)
    except (KeyboardInterrupt, SystemExit):
        print("\n[-] Arrêt du Honeypot.", flush=True)


if __name__ == "__main__":
    main()
