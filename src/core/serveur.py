"""Socle réseau commun à tous les leurres.

- un seul endroit pour ouvrir un port (bind + listen avec une vraie file d'attente),
- un timeout sur chaque connexion (un client muet ne bloque plus un thread pour toujours),
- une limite de connexions simultanées par IP (un seul attaquant ne peut plus épuiser les threads),
- un registre d'état pour que main.py sache si chaque port a bien été ouvert.
"""
import os
import socket
import sys
import threading

#taille de la file d'attente des connexions (avant : 5, trop petit sous une rafale de scans)
FILE_ATTENTE = 128

#état de démarrage de chaque service : {nom: True | "message d'erreur"}
ETAT = {}
_ETAT_VERROU = threading.Lock()
_ETAT_CHANGE = threading.Condition(_ETAT_VERROU)

#nombre de connexions ouvertes par IP
_CONNEXIONS = {}
_CONNEXIONS_VERROU = threading.Lock()


def timeout_client():
    """Durée maximale d'inactivité d'un client (secondes), variable TIMEOUT_CLIENT."""
    return float(os.getenv("TIMEOUT_CLIENT", "30"))


def max_connexions_par_ip():
    """Nombre maximal de connexions simultanées depuis une même IP, variable MAX_CONNEXIONS_PAR_IP."""
    return int(os.getenv("MAX_CONNEXIONS_PAR_IP", "50"))


def _signaler(nom, etat):
    with _ETAT_CHANGE:
        ETAT[nom] = etat
        _ETAT_CHANGE.notify_all()


def attendre_demarrage(noms, delai=10):
    """Attend que tous les services aient essayé d'ouvrir leur port. Renvoie {nom: erreur} pour ceux qui ont échoué."""
    with _ETAT_CHANGE:
        _ETAT_CHANGE.wait_for(lambda: all(n in ETAT for n in noms), timeout=delai)
        return {n: ETAT.get(n, "pas de réponse au démarrage") for n in noms if ETAT.get(n) is not True}


def creer_socket_ecoute(hote, port):
    serveur = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if sys.platform == "win32":
        #sous windows SO_REUSEADDR permet à 2 programmes d'écouter le même port : on veut l'inverse
        serveur.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        serveur.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    serveur.bind((hote, port))
    serveur.listen(FILE_ATTENTE)
    return serveur


def _prendre_place(ip):
    with _CONNEXIONS_VERROU:
        if _CONNEXIONS.get(ip, 0) >= max_connexions_par_ip():
            return False
        _CONNEXIONS[ip] = _CONNEXIONS.get(ip, 0) + 1
        return True


def _liberer_place(ip):
    with _CONNEXIONS_VERROU:
        _CONNEXIONS[ip] = _CONNEXIONS.get(ip, 1) - 1
        if _CONNEXIONS[ip] <= 0:
            del _CONNEXIONS[ip]


def _executer(handler, client, adresse):
    try:
        client.settimeout(timeout_client())
        handler(client, adresse)
    finally:
        try:
            client.close()
        except OSError:
            pass
        _liberer_place(adresse[0])


def demarrer_serveur(nom, hote, port, handler, message=None):
    """Ouvre le port puis confie chaque connexion acceptée à handler(client, adresse) dans un thread."""
    try:
        serveur = creer_socket_ecoute(hote, port)
    except OSError as erreur:
        _signaler(nom, f"port {port} : {erreur}")
        return
    _signaler(nom, True)
    print(message or f"[+] {nom} en écoute sur le port {port}", flush=True)

    while True:
        client, adresse = serveur.accept()
        if not _prendre_place(adresse[0]):
            #trop de connexions ouvertes par cette IP : on coupe tout de suite, sans thread
            client.close()
            continue
        threading.Thread(target=_executer, args=(handler, client, adresse), daemon=True).start()
