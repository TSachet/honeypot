import socket
import struct

from src.core.gestionnaire_logs import enregistrer_attaque
from src.core.serveur import demarrer_serveur


def _erreur_postgresql():
    """ErrorResponse PostgreSQL bien formé : 'E' + longueur (int32, elle-même comprise) + champs + \\0 final."""
    champs = (
        b"SFATAL\x00VFATAL\x00C28000\x00"
        b"Mno pg_hba.conf entry for host, user \"postgres\", database \"postgres\", no encryption\x00"
        b"\x00"
    )
    return b"E" + struct.pack(">I", len(champs) + 4) + champs


#protocoles en faible interaction : port par défaut, bannière (toujours en OCTETS) et type (texte ou binaire).
#FTP, MySQL et Redis ont chacun leur leurre interactif dédié (services/honeypot_*.py).
SERVICES_TEXTE = {
    #protocoles réseau & administration
    "TELNET": {"port": 2323, "banniere": b"Ubuntu 22.04 LTS\r\nlogin: ", "binaire": False},
    "SMTP": {"port": 2525, "banniere": b"220 mail.entreprise.local ESMTP Postfix\r\n", "binaire": False},
    "POP3": {"port": 1110, "banniere": b"+OK POP3 server ready\r\n", "binaire": False},
    #annuaire & bureau à distance (protocoles binaires)
    "LDAP": {"port": 3890, "banniere": b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00", "binaire": True},
    "RDP": {
        "port": 3389,
        #tpkt + x.224 connection confirm (avant : chaîne str encodée en utf-8, l'octet 0xd0 devenait c3 90)
        "banniere": b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x09\x08\x00\x00\x00\x00\x00",
        "binaire": True,
    },
    #base de données
    "POSTGRESQL": {"port": 5432, "banniere": _erreur_postgresql(), "binaire": True},
}

#nombre maximal de messages capturés par connexion
MAX_MESSAGES = 3


def traiter_client_texte(client_socket, adresse_client, nom_service):
    commandes_recues = []
    try:
        config = SERVICES_TEXTE[nom_service]
        client_socket.sendall(config["banniere"])

        for _ in range(MAX_MESSAGES):
            try:
                donnees = client_socket.recv(1024)
            except socket.timeout:
                #client muet : on s'arrête mais on journalise quand même ce qu'on a (voir finally)
                break
            if not donnees:
                break
            commandes_recues.append(repr(donnees))
            #réponse de refus seulement pour les protocoles texte (pas de texte au milieu d'un protocole binaire)
            if not config["binaire"]:
                client_socket.sendall(b"500 Command not recognized or Access Denied\r\n")
    except Exception:
        pass
    finally:
        #journalisé dans tous les cas (fin normale, timeout ou coupure), avec un marqueur pour les simples scans de port
        enregistrer_attaque(
            protocole=nom_service,
            ip_source=adresse_client[0],
            port_source=adresse_client[1],
            donnees={"charge_utile": commandes_recues, "connexion_vide": not commandes_recues},
        )
        client_socket.close()


def demarrer_service_texte(nom_service, hote="0.0.0.0", port=None):
    if port is None:
        port = SERVICES_TEXTE[nom_service]["port"]
    demarrer_serveur(
        nom_service, hote, port,
        lambda client, adresse: traiter_client_texte(client, adresse, nom_service),
        f"[+] Honeypot Générique [{nom_service}] actif sur le port {port}",
    )
