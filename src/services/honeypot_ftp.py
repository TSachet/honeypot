import hashlib
import os
import random
import socket

from src.core.gestionnaire_logs import enregistrer_attaque
from src.core.serveur import demarrer_serveur

#taille max capturée pour un fichier uploadé (STOR)
TAILLE_MAX_FICHIER = 1024 * 1024
#commandes autorisées avant authentification (comme un vrai ProFTPD)
AVANT_LOGIN = {"USER", "PASS", "QUIT", "FEAT", "AUTH", "OPTS", "NOOP"}


def plage_ports_passifs():
    """Ports utilisés pour le mode passif (FTP_PASV_PORTS=30000-30009). Vide = port libre choisi par le système."""
    valeur = os.getenv("FTP_PASV_PORTS", "")
    if "-" in valeur:
        debut, fin = (int(x) for x in valeur.split("-", 1))
        return list(range(debut, fin + 1))
    return []


def ouvrir_canal_passif(hote):
    """Ouvre la socket de données du mode passif et renvoie (socket, port)."""
    ports = plage_ports_passifs()
    random.shuffle(ports)
    for port in ports or [0]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((hote, port))
            s.listen(1)
            s.settimeout(10)
            return s, s.getsockname()[1]
        except OSError:
            s.close()
    raise OSError("aucun port passif libre")


def lire_lignes(client_socket, tampon):
    """Lit le socket jusqu'à avoir au moins une ligne complète. Renvoie (lignes, reste) ; lignes vide = déconnexion."""
    while b"\n" not in tampon:
        morceau = client_socket.recv(1024)
        if not morceau:
            return [], b""
        tampon += morceau
    *lignes, reste = tampon.split(b"\n")
    return [l.decode("utf-8", errors="ignore").strip("\r") for l in lignes], reste


def traiter_client_ftp(client_socket, adresse_client):
    ip, port = adresse_client[0], adresse_client[1]
    canal_passif = None
    try:
        client_socket.sendall(b"220 ProFTPD 1.3.5 Server ready.\r\n")
        utilisateur = None
        est_authentifie = False
        tampon = b""

        while True:
            #le serveur découpe par ligne : "USER a\r\nPASS b\r\n" dans un même paquet = 2 commandes
            lignes, tampon = lire_lignes(client_socket, tampon)
            if not lignes:
                break

            for ligne in lignes:
                if not ligne.strip():
                    continue
                commande = ligne.split(" ")[0].upper()
                arguments = ligne[len(commande) + 1:]

                if not est_authentifie and commande not in AVANT_LOGIN:
                    client_socket.sendall(b"530 Please login with USER and PASS.\r\n")
                    continue

                if commande == "USER":
                    utilisateur = arguments
                    client_socket.sendall(f"331 Password required for {arguments}\r\n".encode())

                elif commande == "PASS":
                    if utilisateur is None:
                        client_socket.sendall(b"503 Login with USER first.\r\n")
                        continue
                    est_authentifie = True
                    #on journalise le couple identifiant / mot de passe
                    enregistrer_attaque("FTP_AUTH", ip, port, {"utilisateur": utilisateur, "pass": arguments})
                    client_socket.sendall(b"230 User logged in.\r\n")

                elif commande == "SYST":
                    client_socket.sendall(b"215 UNIX Type: L8\r\n")

                elif commande == "FEAT":
                    client_socket.sendall(b"211-Features:\r\n PASV\r\n SIZE\r\n UTF8\r\n211 End\r\n")

                elif commande in ("OPTS", "NOOP"):
                    client_socket.sendall(b"200 OK\r\n")

                elif commande == "AUTH":
                    client_socket.sendall(b"504 AUTH not supported.\r\n")

                elif commande == "PWD":
                    client_socket.sendall(b"257 \"/var/www/html\" is the current directory\r\n")

                elif commande in ("CWD", "CDUP"):
                    client_socket.sendall(b"250 CWD command successful\r\n")

                elif commande == "TYPE":
                    client_socket.sendall(b"200 Type set.\r\n")

                elif commande == "PASV":
                    if canal_passif:
                        canal_passif.close()
                    hote_local = client_socket.getsockname()[0]
                    canal_passif, port_passif = ouvrir_canal_passif(hote_local)
                    #adresse annoncée : celle sur laquelle le client nous a joints (ou FTP_PASV_ADRESSE derrière un NAT/Docker)
                    adresse = os.getenv("FTP_PASV_ADRESSE", hote_local).replace(".", ",")
                    client_socket.sendall(f"227 Entering Passive Mode ({adresse},{port_passif // 256},{port_passif % 256}).\r\n".encode())

                elif commande in ("STOR", "RETR", "LIST", "NLST"):
                    if commande in ("STOR", "RETR"):
                        #le bot tente d'uploader un malware ou de récupérer un fichier : on note le nom tout de suite
                        enregistrer_attaque(f"FTP_{commande}", ip, port, {"utilisateur": utilisateur, "fichier_cible": arguments})
                    if canal_passif is None:
                        client_socket.sendall(b"425 Use PASV first.\r\n")
                        continue
                    try:
                        donnees_socket, _ = canal_passif.accept()
                    except OSError:
                        client_socket.sendall(b"425 Can't open data connection.\r\n")
                        continue
                    finally:
                        canal_passif.close()
                        canal_passif = None

                    with donnees_socket:
                        donnees_socket.settimeout(10)
                        if commande == "STOR":
                            client_socket.sendall(b"150 Opening BINARY mode data connection.\r\n")
                            contenu = b""
                            try:
                                while len(contenu) < TAILLE_MAX_FICHIER:
                                    morceau = donnees_socket.recv(65536)
                                    if not morceau:
                                        break
                                    contenu += morceau
                            except OSError:
                                pass
                            #empreinte du fichier déposé : utilisable directement sur VirusTotal
                            enregistrer_attaque("FTP_FICHIER", ip, port, {
                                "fichier_cible": arguments,
                                "taille": len(contenu),
                                "sha256": hashlib.sha256(contenu).hexdigest(),
                                "debut_hex": contenu[:64].hex(),
                            })
                            client_socket.sendall(b"226 Transfer complete.\r\n")
                        elif commande == "RETR":
                            client_socket.sendall(b"550 Failed to open file.\r\n")
                        else:
                            client_socket.sendall(b"150 Here comes the directory listing.\r\n")
                            donnees_socket.sendall(
                                b"-rw-r--r-- 1 www-data www-data  4096 Oct 12 10:00 index.php\r\n"
                                b"-rw-r--r-- 1 www-data www-data   812 Oct 12 10:00 wp-config.php\r\n"
                            )
                            client_socket.sendall(b"226 Directory send OK.\r\n")

                elif commande == "QUIT":
                    client_socket.sendall(b"221 Goodbye.\r\n")
                    return

                else:
                    client_socket.sendall(b"500 Unknown command.\r\n")

    except Exception:
        pass
    finally:
        if canal_passif:
            canal_passif.close()
        client_socket.close()


def demarrer_honeypot_ftp(hote="0.0.0.0", port=2121):
    demarrer_serveur("FTP", hote, port, traiter_client_ftp, f"[+] Honeypot FTP (Interactif) en écoute sur le port {port}...")
