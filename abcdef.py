import requests
import os
from dotenv import load_dotenv
import base64
from pathlib import Path
from email import message_from_binary_file
from email.policy import default
import re
from bs4 import BeautifulSoup


load_dotenv()


VIRUSTOTAL_API_KEY=os.environ.get("VIRUSTOTAL_API_KEY")

def netoyer_url(url_suspecte):
    if '#' in url_suspecte:
        # url_suspecte.find('#') renvoie la position du caractère (ex: 46)
        # On garde tout du début jusqu'à cette position
        url_suspecte = url_suspecte[:url_suspecte.find('#')]
    
    elif '?' in url_suspecte:
        url_suspecte = url_suspecte[:url_suspecte.find('?')]
    else:
        url_suspecte = url_suspecte
    ind_to_suppr = 0
    ext_ind = 0
    for i in range((len(url_suspecte) - 1),0,-1):
        if url_suspecte[i] == '/':
            ind_to_suppr = i
        elif url_suspecte[i] == '.':
            ext_ind = i
            if ind_to_suppr > ext_ind:
                url_suspecte = url_suspecte[:ind_to_suppr]    
            else:
                break
    return url_suspecte

def get_data_of_url(website_url: str) -> dict:
    """
    This tool allows you to retrieve information about a URL.

    Exemple d'usages: 
    1. get_data_of_url('https://exemple.com')
    2. get_data_of_url('https://exemple.com/redirection1/redirection.../redirectionN')

    Attention, 'https://exemple.com'et 'https://exemple.com/redirection1/redirection.../redirectionN' ont le même URL de racine
    (ils sont tous les deux reliés à 'https://exemple.com'), si tu vois plusieurs fois la même racine d'URL dans un même email, tu peux te contenter 
    d'une seule analyse (le plus grand uniquement) et de reprendre les mêmes resultats pour les autres. 
    Attention, bien que deux URLs puissent avoir la même racine, tu dois analyser l'email en entier, tu ne dois pas te permettre
    de raccourcir l'URL (par exemple pour passer de 'https://exemple.com/redirection1/redirection.../redirectionN' à 'https://exemple.com')

    It takes the URL you wish to analyse as an argument and returns a dictionary of analysis results for your URL, 
    categorised into five categories: “malicious”, “suspicious”, “undetected”, “harmless” and “timeout”, 
    along with their respective scores.

    Here are two examples of the output:
    {“malicious”: 17, “suspicious”: 0, “undetected”: 29, “harmless”: 46, “timeout”: 0}
    {“malicious”: 0, “suspicious”: 0, “undetected”: 59, “harmless”: 46, “timeout”: 2}

    A URL is categorised as dangerous if the “malicious” or “suspicious” category has a score of 1 or higher.

    There are two possible reasons why a URL might return an 'unknown' status: either the URL provided is incorrect, 
    in which case you should check that you have used the correct link, or the link is too recent, which is highly suspicious.
    """
    
    api_url = "https://www.virustotal.com/api/v3/urls/"

    website_url = analyser_redirections(website_url).strip('=')
    #print(website_url)
    website_url = netoyer_url(website_url)
    #print(website_url)

    url_id = base64.b64encode(website_url.encode('utf-8')).decode('utf-8').strip('=')
    #print('-'*50)
    #print(url_id)
    url = api_url + url_id

    #print(url)

    headers = {
        "accept": "application/json",
        "x-apikey": VIRUSTOTAL_API_KEY
    }
    
    try:


        response = requests.get(url, headers=headers)
        data_dict = response.json()
        if "error" in data_dict:
            error_code = data_dict["error"].get("code")
            if error_code == "NotFoundError":
                return {
                    "status": "unknown",
                    "analysis": "URL not recognised by VirusTotal. Please note: a very recent or dynamically generated link may not yet have been indexed, which is a common technique used in targeted phishing campaigns."
                }
            else:
                return {"error": data_dict["error"].get("message", "Erreur API inconnue")}

        if "data" in data_dict:
            stats = data_dict["data"]["attributes"]["last_analysis_stats"]
            return stats
        else:
            return {"error": f"Erreur de communication avec l'API (Code {response.status_code})"}
        
    except Exception as e:
        return {"error": f"Technical error during the tool calling : {str(e)}"}

#print(get_data_of_url("https://amazon-prime.club"))


def analyser_redirections(url_suspecte):

    proxies = {
        'http': 'socks5h://127.0.0.1:9050',#9150 for the web version
        'https': 'socks5h://127.0.0.1:9050'#9150 for the web version
    }
    en_tetes = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36'
    }

    #print(f"Analyse de : {url_suspecte}\n" + "-"*40)
    print(url_suspecte)

    try:
        reponse = requests.get(url_suspecte, headers=en_tetes, allow_redirects=True, timeout=10, proxies=proxies)

        if reponse.history:
            return reponse.url
        else:
            print('no redirections')
            return url_suspecte

    except Exception as e: 
        print(e)
        return url_suspecte

def nettoyer_html(code_html):
    """
    Parse le HTML intelligemment pour extraire le texte visible,
    en ignorant le spam caché (display:none) et les balises techniques.
    """
    # On charge le HTML dans BeautifulSoup
    soup = BeautifulSoup(code_html, 'html.parser')
    
    liste_url = ['']
    url_extracted=""

    # 1. Détruire les balises de structure et de métadonnées
    # (Remarque : bs4 n'est pas sensible à la casse, il trouvera <tiTlE> ou <ObJECT>)
    for element in soup(["style", "script", "head", "title", "meta", "object"]):
        element.extract() # extract() supprime l'élément de l'arbre HTML
        
    # 2. Détruire les éléments invisibles (Bayesian Poisoning / Spam)
    # On cherche toutes les balises qui ont un attribut 'style'
    for tag in soup.find_all(attrs={"style": True}):
        # On nettoie la chaîne (minuscules, sans espaces) pour repérer "display:none"
        style_clean = tag['style'].lower().replace(' ', '')
        if 'display:none' in style_clean:
            tag.extract()
            
    # 3. Détruire les commentaires HTML (souvent utilisés par les spammeurs)
    from bs4 import Comment
    for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
        comment.extract()
        
    for a_tag in soup.find_all('a', href=True):
        texte_lien = a_tag.get_text(strip=True) # Récupère le texte du bouton/lien
        url = a_tag['href']                     # Récupère l'URL cible
        
        # On crée une nouvelle chaîne de caractères combinant le texte et l'URL
        if texte_lien:
            nouveau_texte = f" {texte_lien} [{url}] "
            url_extracted = f"{url}"
        

        # On remplace la balise <a> dans l'arbre HTML par notre texte brut
        #a_tag.replace_with(nouveau_texte)
        
        
        if url_extracted not in liste_url:
            # On remplace la balise <a> dans l'arbre HTML par notre texte brut
            a_tag.replace_with(nouveau_texte)
            liste_url.append(url_extracted)
        else:
            a_tag.replace_with('')
        
    #print(liste_url)   
        

    # 4. Récupérer le texte propre restant
    texte_brut = soup.get_text(separator=' ')
    
    # 5. Nettoyer les espaces et sauts de ligne multiples
    texte_propre = re.sub(r'\s+', ' ', texte_brut).strip()
    
    return texte_propre

def analyser_emails(nom_dossier="to_manage"):
    # Création d'un objet Path pour une gestion propre selon l'OS
    dossier = Path(nom_dossier)

    # 1. Vérification de la bonne existence du dossier
    if not dossier.exists() or not dossier.is_dir():
        print(f"[-] Erreur : Le dossier '{nom_dossier}' est introuvable.")
        print(f"    Chemin testé : {dossier.resolve()}")
        return

    # 2. Ciblage exclusif des fichiers avec l'extension .eml
    fichiers_eml = list(dossier.glob("*.eml"))

    if not fichiers_eml:
        print(f"[-] Aucun fichier .eml n'a été trouvé dans le dossier '{nom_dossier}'.")
        return

    print(f"[+] {len(fichiers_eml)} fichier(s) .eml trouvé(s). Début du traitement...\n")
    emails = []
    # 3. Boucle de lecture avec gestion des exceptions (Try/Except)
    for chemin_fichier in fichiers_eml:
        print(f"--- Fichier : {chemin_fichier.name} ---")
        try:
            # Ouverture en mode binaire pour esquiver les erreurs de décodage UTF-8/ASCII
            with open(chemin_fichier, 'rb') as f:
                # Le parser natif gère la structure complexe (MIME, headers, corps)
                msg = message_from_binary_file(f, policy=default)

                # Extraction des métadonnées avec des valeurs par défaut sécurisées
                sujet = msg.get('Subject', 'Aucun objet')
                expediteur = msg.get('From', 'Inconnu')
                date = msg.get('Date', 'Date non spécifiée')

                #print(f"    De    : {expediteur}")
                #print(f"    Sujet : {sujet}")
                #print(f"    Date  : {date}")

                # --- NOUVELLE LOGIQUE DE FALLBACK ---
                corps_texte = ""
                corps_html = ""
                contenu_final = ""
                
                if msg.is_multipart():
                    for part in msg.walk():
                        if part.is_multipart():
                            continue
                        
                        type_contenu = part.get_content_type()
                        
                        # On stocke ce qu'on trouve au fur et à mesure
                        if type_contenu == 'text/plain':
                            corps_texte += part.get_content()
                        elif type_contenu == 'text/html':
                            corps_html += part.get_content()
                else:
                    # Cas d'un email simple (non-multipart)
                    type_contenu = msg.get_content_type()
                    if type_contenu == 'text/html':
                        corps_html = msg.get_content()
                    else:
                        corps_texte = msg.get_content()
                
                # --- PRISE DE DÉCISION ---
                if corps_texte != "":
                    contenu_final += corps_texte
                    #print("    [Format extrait : text/plain]")
                if corps_html != "":
                    contenu_final += nettoyer_html(corps_html)
                    #print("    [Format extrait : text/html (nettoyé)]")
                else:
                    contenu_final = "Aucun contenu texte ou HTML lisible trouvé."

                emails.append({
                "email": {"sender": expediteur, "date": date,"subject": sujet, "body": contenu_final},
                    "is_spam": None,
                    "spam_reason": None,
                    "need_response": False,
                    "email_category": None,
                    "email_draft": None,
                    "messages": []
                })
                

        except PermissionError:
            print(f"[!] Erreur de permission : Impossible de lire {chemin_fichier.name}. Vérifie les droits.")
        except Exception as e:
            # Si un fichier est corrompu, la boucle continue avec le suivant
            print(f"[!] Erreur inattendue lors de l'analyse de {chemin_fichier.name} : {e}")
            
        #print("-" * 50)
    return emails