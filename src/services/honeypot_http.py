import os
import random
import string

from src.core.gestionnaire_logs import enregistrer_attaque
from src.core.serveur import demarrer_serveur

#taille max lue pour une requête (en-têtes + corps) : on capture les payloads sans se laisser saturer
TAILLE_MAX_REQUETE = 64 * 1024

#fausse page de connexion wordpress basique pour piéger les bots de brute-force
FAUSSE_PAGE_WP = """<!DOCTYPE html><html><head><title>WordPress &rsaquo; Log In</title></head>
<body><form action="/wp-login.php" method="post">
Username: <input type="text" name="log"><br>
Password: <input type="password" name="pwd"><br>
<input type="submit" value="Log In"></form></body></html>"""

#fausse réponse 404 pour paraître réel quand l'attaquant cherche une page au hasard
FAUSSE_404 = "<html><body><h1>404 Not Found</h1></body></html>"


def _fausse_cle_aws():
    #AKIAIOSFODNN7EXAMPLE est la clé d'exemple de la doc AWS : les bots la reconnaissent.
    #on fabrique une clé au bon format (AKIA + 16 caractères), stable pendant toute l'exécution
    return os.getenv("HTTP_FAUX_AWS_KEY") or "AKIA" + "".join(random.choices(string.ascii_uppercase + "234567", k=16))


FAUSSE_CLE_AWS = _fausse_cle_aws()
FAUX_SECRET_AWS = "".join(random.choices(string.ascii_letters + string.digits + "/+", k=40))


def reponse_http(code, texte, corps, type_contenu="text/html"):
    corps_octets = corps.encode("utf-8")
    entetes = (
        f"HTTP/1.1 {code} {texte}\r\n"
        "Server: Apache/2.4.41 (Ubuntu)\r\n"
        f"Content-Type: {type_contenu}\r\n"
        f"Content-Length: {len(corps_octets)}\r\n"
        "Connection: close\r\n\r\n"
    )
    return entetes.encode("utf-8") + corps_octets


def lire_requete(client_socket):
    """Lit les en-têtes complets puis le corps annoncé par Content-Length (même s'il arrive dans plusieurs paquets)."""
    donnees = b""
    while b"\r\n\r\n" not in donnees and len(donnees) < TAILLE_MAX_REQUETE:
        morceau = client_socket.recv(4096)
        if not morceau:
            break
        donnees += morceau

    entete_brut, _, corps = donnees.partition(b"\r\n\r\n")
    lignes = entete_brut.decode("utf-8", errors="replace").split("\r\n")
    entetes = {}
    for ligne in lignes[1:]:
        if ":" in ligne:
            cle, valeur = ligne.split(":", 1)
            entetes[cle.strip()] = valeur.strip()

    try:
        longueur = int(entetes.get("Content-Length", entetes.get("content-length", "0")))
    except ValueError:
        longueur = 0
    longueur = min(max(longueur, 0), TAILLE_MAX_REQUETE)
    while len(corps) < longueur:
        morceau = client_socket.recv(min(4096, longueur - len(corps)))
        if not morceau:
            break
        corps += morceau
    return lignes[0], entetes, corps, len(donnees) >= TAILLE_MAX_REQUETE


def traiter_client_http(client_socket, adresse_client):
    try:
        ligne_commande, entetes, corps, tronque = lire_requete(client_socket)
        morceaux = ligne_commande.split(" ")
        if len(morceaux) < 2:
            return
        methode, chemin = morceaux[0], morceaux[1]

        #on enregistre tout dans le json pour analyser le comportement du bot
        enregistrer_attaque(
            protocole="HTTP",
            ip_source=adresse_client[0],
            port_source=adresse_client[1],
            donnees={
                "methode": methode,
                "chemin": chemin,
                "user_agent": entetes.get("User-Agent", ""),
                "entetes": entetes,
                "payload": corps.decode("utf-8", errors="replace"),
                "tronque": tronque,
            },
        )

        #interaction conditionnelle selon ce que le bot essaie de scanner
        if "wp-login.php" in chemin or "admin" in chemin:
            client_socket.sendall(reponse_http(200, "OK", FAUSSE_PAGE_WP))
        elif ".env" in chemin or "config" in chemin:
            fausse_config = f"DB_PASS=f4k3_p4ssw0rd!\nAWS_ACCESS_KEY_ID={FAUSSE_CLE_AWS}\nAWS_SECRET_ACCESS_KEY={FAUX_SECRET_AWS}\n"
            client_socket.sendall(reponse_http(200, "OK", fausse_config, "text/plain"))
        else:
            client_socket.sendall(reponse_http(404, "Not Found", FAUSSE_404))

    except Exception:
        pass
    finally:
        client_socket.close()


def demarrer_honeypot_http(hote="0.0.0.0", port=8080):
    demarrer_serveur("HTTP", hote, port, traiter_client_http,
                     f"[+] Honeypot HTTP (Interactif) en écoute sur le port {port}...")
