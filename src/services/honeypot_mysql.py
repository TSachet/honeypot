import os
import struct

from src.core.gestionnaire_logs import enregistrer_attaque
from src.core.serveur import demarrer_serveur

VERSION = b"5.7.40-log"

#capacités annoncées : protocol_41, secure_connection, plugin_auth, connect_with_db... (sans SSL)
CAPACITES = 0x0008F7DF & ~0x0800


def paquet(sequence, contenu):
    """Paquet MySQL : longueur sur 3 octets (little endian) + numéro de séquence + contenu."""
    return struct.pack("<I", len(contenu))[:3] + bytes([sequence]) + contenu


def construire_handshake(thread_id=None, sel=None):
    """Handshake v10 d'un vrai MySQL 5.7 (avant : longueur annoncée 74 pour 48 octets réels, les vrais clients restaient bloqués)."""
    thread_id = thread_id if thread_id is not None else struct.unpack("<I", os.urandom(4))[0] & 0xFFFF
    #sel de 20 octets sans octet nul
    sel = sel or bytes((b % 94) + 33 for b in os.urandom(20))
    contenu = (
        b"\x0a" + VERSION + b"\x00"
        + struct.pack("<I", thread_id)
        + sel[:8] + b"\x00"
        + struct.pack("<H", CAPACITES & 0xFFFF)
        + b"\x21"  #utf8_general_ci
        + struct.pack("<H", 0x0002)  #status : autocommit
        + struct.pack("<H", CAPACITES >> 16)
        + bytes([21])
        + b"\x00" * 10
        + sel[8:20] + b"\x00"
        + b"mysql_native_password\x00"
    )
    return paquet(0, contenu)


def construire_erreur_acces(utilisateur, ip, sequence=2):
    message = f"Access denied for user '{utilisateur}'@'{ip}' (using password: YES)".encode()
    return paquet(sequence, b"\xff" + struct.pack("<H", 1045) + b"#28000" + message)


def analyser_login(donnees):
    """Extrait utilisateur, hash du mot de passe et base demandée du paquet HandshakeResponse41 (tolère les paquets tronqués)."""
    infos = {}
    try:
        contenu = donnees[4:]
        capacites = struct.unpack("<I", contenu[0:4])[0]
        position = 32  #capacités(4) + taille max(4) + charset(1) + réservé(23)
        fin = contenu.index(b"\x00", position)
        infos["utilisateur"] = contenu[position:fin].decode("utf-8", errors="replace")
        position = fin + 1
        if capacites & 0x8000:  #secure_connection : longueur sur 1 octet
            longueur = contenu[position]
            infos["hash_mot_de_passe"] = contenu[position + 1:position + 1 + longueur].hex()
            position += 1 + longueur
        if capacites & 0x0008 and position < len(contenu):  #connect_with_db
            fin = contenu.index(b"\x00", position)
            infos["base"] = contenu[position:fin].decode("utf-8", errors="replace")
    except (ValueError, IndexError, struct.error):
        pass
    return infos


def traiter_client_mysql(client_socket, adresse_client):
    try:
        client_socket.sendall(construire_handshake())

        donnees = client_socket.recv(4096)
        if donnees:
            infos = analyser_login(donnees)
            #on garde aussi tout en hexa pour analyse
            infos["charge_utile_hex"] = donnees.hex()
            enregistrer_attaque(
                protocole="MYSQL_AUTH",
                ip_source=adresse_client[0],
                port_source=adresse_client[1],
                donnees=infos,
            )
            sequence = (donnees[3] + 1) % 256 if len(donnees) > 3 else 2
            client_socket.sendall(construire_erreur_acces(infos.get("utilisateur", ""), adresse_client[0], sequence))

    except Exception:
        pass
    finally:
        client_socket.close()


def demarrer_honeypot_mysql(hote="0.0.0.0", port=3306):
    demarrer_serveur("MYSQL", hote, port, traiter_client_mysql, f"[+] Honeypot MYSQL en écoute sur le port {port}...")
