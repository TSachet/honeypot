from src.core.gestionnaire_logs import enregistrer_attaque
from src.core.serveur import demarrer_serveur

INFO = b"# Server\r\nredis_version:6.2.6\r\nredis_mode:standalone\r\nos:Linux 5.15.0-91-generic x86_64\r\n"


def decouper_commandes(tampon):
    """Extrait les commandes complètes du tampon (format RESP "*2\\r\\n$4\\r\\nAUTH..." ou commande "inline").

    Renvoie (liste de commandes = listes d'arguments en str, reste du tampon non encore complet).
    """
    commandes = []
    while tampon:
        if tampon.startswith(b"*"):
            fin = tampon.find(b"\r\n")
            if fin < 0:
                break
            try:
                nombre = int(tampon[1:fin])
            except ValueError:
                tampon = tampon[fin + 2:]
                continue
            position, arguments, complet = fin + 2, [], True
            for _ in range(max(nombre, 0)):
                fin_longueur = tampon.find(b"\r\n", position)
                if fin_longueur < 0 or tampon[position:position + 1] != b"$":
                    complet = False
                    break
                try:
                    longueur = int(tampon[position + 1:fin_longueur])
                except ValueError:
                    complet = False
                    break
                debut = fin_longueur + 2
                if len(tampon) < debut + longueur + 2:
                    complet = False
                    break
                arguments.append(tampon[debut:debut + longueur].decode("utf-8", errors="replace"))
                position = debut + longueur + 2
            if not complet:
                break
            commandes.append(arguments)
            tampon = tampon[position:]
        else:
            fin = tampon.find(b"\n")
            if fin < 0:
                break
            ligne = tampon[:fin].decode("utf-8", errors="replace").strip()
            tampon = tampon[fin + 1:]
            if ligne:
                commandes.append(ligne.split())
    return commandes, tampon


def reponse(arguments):
    """Réponse RESP selon le PREMIER mot de la commande (avant : simple recherche de sous-chaîne)."""
    nom = arguments[0].upper() if arguments else ""
    if nom == "PING":
        return b"+PONG\r\n"
    if nom == "INFO":
        return b"$" + str(len(INFO)).encode() + b"\r\n" + INFO + b"\r\n"
    if nom in ("AUTH", "SET", "SELECT", "FLUSHALL", "FLUSHDB", "SLAVEOF", "REPLICAOF", "QUIT"):
        return b"+OK\r\n"
    if nom == "GET":
        return b"$-1\r\n"
    if nom == "DBSIZE":
        return b":0\r\n"
    if nom == "KEYS":
        return b"*0\r\n"
    if nom == "CONFIG" and len(arguments) > 1 and arguments[1].upper() == "SET":
        return b"+OK\r\n"
    if nom == "CONFIG":
        return b"*0\r\n"
    return f"-ERR unknown command '{arguments[0] if arguments else ''}'\r\n".encode()


def traiter_client_redis(client_socket, adresse_client):
    try:
        tampon = b""
        while True:
            morceau = client_socket.recv(4096)
            if not morceau:
                break
            tampon += morceau
            commandes, tampon = decouper_commandes(tampon)
            for arguments in commandes:
                #on journalise la commande telle qu'envoyée (casse conservée : les mots de passe AUTH restent exacts)
                enregistrer_attaque(
                    protocole="REDIS_CMD",
                    ip_source=adresse_client[0],
                    port_source=adresse_client[1],
                    donnees={"commande": " ".join(arguments), "arguments": arguments},
                )
                client_socket.sendall(reponse(arguments))
                if arguments and arguments[0].upper() == "QUIT":
                    return
            if len(tampon) > 65536:
                #commande incomplète géante : on abandonne
                break
    except Exception:
        pass
    finally:
        client_socket.close()


def demarrer_honeypot_redis(hote="0.0.0.0", port=6379):
    demarrer_serveur("REDIS", hote, port, traiter_client_redis, f"[+] Honeypot REDIS en écoute sur le port {port}...")
