import logging
import os
import socket
import subprocess
import threading
from pathlib import Path

import paramiko

from src.core.config import RACINE_PROJET
from src.core.gestionnaire_logs import enregistrer_attaque
from src.core.serveur import demarrer_serveur, timeout_client

#paramiko affiche une trace complète à chaque scan de port : on garde la console lisible
logging.getLogger("paramiko").setLevel(logging.CRITICAL)

#bannière annoncée : celle d'un vrai OpenSSH Ubuntu (par défaut paramiko annonce "SSH-2.0-paramiko_x.y", ce qui trahit le honeypot)
BANNIERE_PAR_DEFAUT = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
INVITE = b"root@server:~# "

#fausses réponses du shell quand on n'a pas de sandbox docker (ex: honeypot lui-même dans un conteneur)
REPONSES_SIMULEES = {
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "pwd": "/root",
    "hostname": "server",
    "uname": "Linux",
    "uname -a": "Linux server 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "ls": "backup.tar.gz  notes.txt",
    "ls -la": "total 12\ndrwx------ 2 root root 4096 Oct 12 10:00 .\n-rw-r--r-- 1 root root  120 Oct 12 10:00 notes.txt",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
}

_CLE_HOTE = None
_CLE_VERROU = threading.Lock()


def chemin_cle_hote():
    valeur = os.getenv("SSH_HOST_KEY")
    if valeur:
        chemin = Path(valeur)
        return chemin if chemin.is_absolute() else RACINE_PROJET / chemin
    return RACINE_PROJET / "data" / "ssh_host_rsa_key"


def cle_hote():
    """Clé d'hôte RSA chargée depuis un fichier (créée au 1er lancement) : elle ne change plus à chaque redémarrage."""
    global _CLE_HOTE
    with _CLE_VERROU:
        if _CLE_HOTE is None:
            chemin = chemin_cle_hote()
            try:
                _CLE_HOTE = paramiko.RSAKey.from_private_key_file(str(chemin))
            except (OSError, paramiko.SSHException):
                _CLE_HOTE = paramiko.RSAKey.generate(2048)
                try:
                    chemin.parent.mkdir(parents=True, exist_ok=True)
                    _CLE_HOTE.write_private_key_file(str(chemin))
                except OSError:
                    #dossier en lecture seule : on garde la clé en mémoire
                    print(f"[!] Impossible d'enregistrer la clé SSH dans {chemin}", flush=True)
        return _CLE_HOTE


def executer_commande_simulee(commande):
    #renvoie une réponse plausible sans rien exécuter du tout
    if commande in REPONSES_SIMULEES:
        return REPONSES_SIMULEES[commande]
    nom = commande.split(" ")[0]
    return f"bash: {nom}: command not found"


def executer_commande(commande):
    #mode "docker" : exécution réelle dans un conteneur sandbox isolé (nécessite le cli docker sur la machine)
    #mode "simulate" (défaut) : réponses simulées, aucune exécution
    if os.getenv("SSH_SANDBOX", "simulate").lower() == "docker":
        try:
            resultat = subprocess.run(
                ["docker", "exec", "sandbox_generique", "sh", "-c", commande],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return resultat.stdout if resultat.stdout else resultat.stderr
        except FileNotFoundError:
            pass
        except subprocess.TimeoutExpired:
            return "Command timed out"
    return executer_commande_simulee(commande)


def formater_sortie(reponse):
    #sauts de ligne façon terminal (\r\n) et retour à la ligne final
    texte = reponse.replace("\r\n", "\n").replace("\n", "\r\n")
    if texte and not texte.endswith("\r\n"):
        texte += "\r\n"
    return texte.encode("utf-8")


class InterfaceServeurSSH(paramiko.ServerInterface):
    def __init__(self, adresse_client):
        self.adresse_client = adresse_client
        self.event = threading.Event()
        #commande reçue en mode "ssh user@hote 'commande'" (exec)
        self.commande_exec = None

    def check_auth_password(self, username, password):
        enregistrer_attaque(
            protocole="SSH_AUTH",
            ip_source=self.adresse_client[0],
            port_source=self.adresse_client[1],
            donnees={"nom_utilisateur": username, "mot_de_passe": password},
        )
        #le piège : on accepte n'importe quel mot de passe
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username, key):
        #on journalise les tentatives par clé (empreinte) puis on refuse pour forcer le mot de passe
        enregistrer_attaque(
            protocole="SSH_AUTH_CLE",
            ip_source=self.adresse_client[0],
            port_source=self.adresse_client[1],
            donnees={"nom_utilisateur": username, "type_cle": key.get_name(), "empreinte": key.get_fingerprint().hex()},
        )
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_exec_request(self, channel, command):
        #les bots font souvent "ssh root@ip 'wget ...'" sans ouvrir de shell
        self.commande_exec = command.decode("utf-8", errors="replace")
        self.event.set()
        return True


def journaliser_commande(adresse_client, commande, mode):
    enregistrer_attaque(
        protocole="SSH_CMD",
        ip_source=adresse_client[0],
        port_source=adresse_client[1],
        donnees={"commande": commande, "mode": mode},
    )


def shell_interactif(canal, adresse_client):
    """Faux terminal : on accumule les caractères tapés (avec écho) et on traite la ligne à l'appui sur Entrée."""
    canal.send(b"Welcome to Ubuntu 22.04 LTS\r\n\r\n" + INVITE)
    tampon = ""
    dernier_cr = False
    while True:
        octets = canal.recv(1024)
        if not octets:
            break
        for caractere in octets.decode("utf-8", errors="ignore"):
            if caractere in ("\r", "\n"):
                #un client peut envoyer \r\n : on ignore le \n qui suit un \r déjà traité
                if caractere == "\n" and dernier_cr:
                    dernier_cr = False
                    continue
                dernier_cr = caractere == "\r"
                canal.send(b"\r\n")
                commande = tampon.strip()
                tampon = ""
                if not commande:
                    canal.send(INVITE)
                    continue
                if commande in ("exit", "quit", "logout"):
                    canal.send(b"logout\r\n")
                    return
                journaliser_commande(adresse_client, commande, "shell")
                canal.send(formater_sortie(executer_commande(commande)))
                canal.send(INVITE)
            elif caractere in ("\x7f", "\x08"):
                #retour arrière : on efface le dernier caractère à l'écran
                dernier_cr = False
                if tampon:
                    tampon = tampon[:-1]
                    canal.send(b"\x08 \x08")
            elif caractere == "\x03":
                #ctrl+c : on abandonne la ligne en cours
                dernier_cr = False
                tampon = ""
                canal.send(b"^C\r\n" + INVITE)
            elif caractere == "\x04" and not tampon:
                #ctrl+d sur une ligne vide = déconnexion
                canal.send(b"logout\r\n")
                return
            elif caractere >= " " or caractere == "\t":
                dernier_cr = False
                tampon += caractere
                #écho : l'attaquant voit ce qu'il tape, comme sur un vrai serveur
                canal.send(caractere.encode("utf-8"))


def traiter_client_ssh(client_socket, adresse_client):
    transport = None
    try:
        transport = paramiko.Transport(client_socket)
        transport.local_version = os.getenv("SSH_BANNIERE", BANNIERE_PAR_DEFAUT)
        transport.add_server_key(cle_hote())
        serveur = InterfaceServeurSSH(adresse_client)
        transport.start_server(server=serveur)

        canal = transport.accept(20)
        if canal is None:
            return

        serveur.event.wait(10)
        if not serveur.event.is_set():
            return

        #inactivité max dans la session (paramiko gère lui-même le timeout du socket brut)
        canal.settimeout(timeout_client())
        if serveur.commande_exec is not None:
            #mode exec : une commande, sa sortie, son code de retour, puis fermeture
            journaliser_commande(adresse_client, serveur.commande_exec, "exec")
            canal.send(executer_commande(serveur.commande_exec).replace("\r\n", "\n").rstrip("\n").encode("utf-8") + b"\n")
            canal.send_exit_status(0)
        else:
            shell_interactif(canal, adresse_client)
        canal.close()

    except Exception:
        pass
    finally:
        if transport is not None:
            transport.close()
        client_socket.close()


def demarrer_honeypot_ssh(hote="0.0.0.0", port=2222):
    #on charge (ou crée) la clé d'hôte avant d'accepter les connexions
    cle_hote()
    demarrer_serveur("SSH", hote, port, traiter_client_ssh, f"[+] Honeypot SSH en écoute sur le port {port}...")
