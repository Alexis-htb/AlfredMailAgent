import os
from dotenv import load_dotenv
import json
from langchain_huggingface import ChatHuggingFace, HuggingFaceEndpoint
from typing import TypedDict, List, Dict, Any, Optional, Annotated
from langgraph.graph import StateGraph, START, END
from langchain_core.messages import HumanMessage
from langfuse.langchain import CallbackHandler
import operator
from langchain_core.tools import tool
from langgraph.prebuilt import ToolNode, tools_condition
from pathlib import Path
from email import message_from_binary_file
from email.policy import default
from abcdef import get_data_of_url, analyser_emails
from mcp_gmail_tools import chercher_emails_gmail
from IPython.display import Image, display

# Génère et affiche l'image


load_dotenv()

LANGFUSE_SECRET_KEY = os.environ.get("LANGFUSE_SECRET_KEY")
LANGFUSE_PUBLIC_KEY = os.environ.get("LANGFUSE_PUBLIC_KEY")
LANGFUSE_BASE_URL = "https://cloud.langfuse.com" 
VIRUSTOTAL_API_KEY=os.environ.get("VIRUSTOTAL_API_KEY")

langfuse_handler = CallbackHandler()

# Connexion à un modèle hébergé sur Hugging Face
llm = HuggingFaceEndpoint(
    repo_id="deepseek-ai/DeepSeek-V4-Flash", # ou tout autre modèle
    provider="novita",
    task="text-generation",
    max_new_tokens=4096,
    huggingfacehub_api_token=os.environ.get("HF_API_KEY"),
    temperature=0.0
)


class EmailState(TypedDict):
    # L'email en cours de traitement
    email: Optional[Dict[str, Any]]  # Contient sujet, expéditeur, corps, etc.

    # Catégorie de l'email (enquête, plainte, etc.)
    email_category: Optional[str]

    # Raison pourquoi l'email a été marqué comme spam
    spam_reason: Optional[str]

    # Analyse et décisions
    is_spam: Optional[bool]
    
    # Génération de réponse
    email_draft: Optional[str]

    # Doit être répondu
    need_response: Optional[bool]
    
    # Métadonnées de traitement
    messages: Annotated[list, operator.add]  # Suivre la conversation avec le LLM pour l'analyse

    # Mémoire du noeud source
    sender: Optional[str]

'''
@tool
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
    print("tool for url safety check called")
    return abcdef.get_data_of_url(website_url)
'''

# Initialiser notre LLM
model = ChatHuggingFace(llm=llm)

tools = [get_data_of_url,chercher_emails_gmail]
llm_with_tools = model.bind_tools(tools)

def load_email(state: EmailState):
    """Alfred charge sa mémoire"""
    consignes = """Vous êtes Alfred, le majordome. Votre travail global est d'analyser les emails que Mr Wayne reçoit, 
    votre travail ici est de générer un dictionnaire correspondant à l'email que vous avez lu. Voici le format de rendu : 
    {"sender": expediteur, "date": date,"subject": sujet, "body": contenu_final}.
    pour se faire tu dois utiliser l'outil 'chercher_emails_gmail' avec le paramètre 'is:unread' et max_results: 1.
    ne répond toujours UNIQUEMENT le dictionnaire et rien d'autre, pas de formattage markdown, pas de texte. UNIQUEMENT le dictionnaire"""

    state_messages = state.get("messages",[])
    prompt = [HumanMessage(content=consignes)] + state_messages

    reponse = llm_with_tools.invoke(prompt, config={"callbacks": [langfuse_handler]})

    if hasattr(reponse, "tool_calls") and reponse.tool_calls:
        print("j'appele un outil")
        return {"messages": [reponse],
                "sender": "load_email"
                }
    
    print("j'appele aucun outil")
    email_data = json.loads(reponse.content)
    email = {
                "email":email_data,
                "is_spam": None,
                "spam_reason": None,
                "need_response": False,
                "email_category": None,
                "email_draft": None,
                "messages": []
            }
    """
    state["email"] = email
    print(state["email"])
    """
    print("je suis ici")
    return {
        "messages" : [reponse],
        "email" : email
    }


def read_email(state: EmailState):
    """Alfred lit et enregistre l'email entrant"""
    print("cc")
    #print(state["email"])
    email = state["email"]
    prompt = f"""
    En tant qu'Alfred le majordome, analysez cet email et déterminez s'il s'agit de spam ou s'il est légitime.
    
    email :
    De : {email['sender']}
    Sujet : {email['subject']}
    Corps : {email['body']}
    
    Tu dois déterminer si cet email est du spam. S'il s'agit de spam, explique pourquoi.
    S'il est légitime, catégorise-le (en utilisant : "inquiry", "complaint", "thank you", "request", "information"),
    ainsi que de déterminer si l'email à besoin d'une réponse, si oui, tu devras mettre "need_response: oui" dans ta réponse, 
    si non, tu devras mettre "need_response: non", comme indiqué dans le modèle.

    Si l'email contient un lien, tu dois impérativement utiliser l'outil "get_data_of_url" avant de donner ton verdict.
    Si plusieurs liens liés au même domaine sont présent, analyse seulement le plus grand, car le résultat des autres sera le même.

    Si le lien de l'email à été catégorisé négativement, tu dois IMPERATIVEMENT mettre 'is_spam: oui' comme réponse,
    ainsi que de donner les raisons. Tu dois suivre les modèles donnés en exemple. Tu ne dois JAMAIS répondre en gras,
    contente toi de mettre du texte simple.

    Modèles à suivre à la lettre, pour formuler ta réponse, en fonction de si c'est un email légitime ou un spam :

    Pour un email spam :

    is_spam: oui

    raisons: 
    [raison_1]
    [raison_2]
    ...
    [raison_N]

    need_response: non

    
    Pour un email légitime :

    is_spam: non
    need_response: oui ou non (selon ce que tu détermine, mais tu dois en choisir un des deux)
    category: email's category
    """
    
    # Ici nous pourrions faire un prétraitement initial
    print(f"Alfred traite un email de {email['sender']} avec le sujet : {email['subject']}")
    
    # Aucun changement d'état nécessaire ici
    return {"messages": [HumanMessage(content=prompt)]}

def classify_email(state: EmailState):
    """Alfred utilise un LLM pour déterminer si l'email est spam ou légitime"""

    print("classify_email")
    #Logique d'optimisation de la consommation de token : on sauvegarde les trois derniers messages + le prompt initial
    tous_les_messages = state["messages"]
    if len(tous_les_messages) > 4:
        # On crée un "sandwich" : [Prompt initial] + [Dernier appel d'outil] + [Résultat de l'outil]
        messages_a_envoyer = [tous_les_messages[0]] + tous_les_messages[-3:]
    else:
        # Premier passage normal
        messages_a_envoyer = tous_les_messages
    
    response = llm_with_tools.invoke(messages_a_envoyer,config={"callbacks": [langfuse_handler]})

    if hasattr(response, "tool_calls") and response.tool_calls:
        return {"messages": [response],
                "sender": "classify_email"}
    
    # Parsing
    response_text = response.content.lower()
    is_spam = ("is_spam: oui" in response_text or "**is_spam:** oui" in response_text)
    print("is spam: ",is_spam)
    need_response = False
    # Extraire une raison si c'est du spam
    spam_reason = None
    if is_spam and ("raisons:" in response_text or "raisons :" in response_text):
        spam_reason = response_text.split("raisons:")[1].strip()
    
    # Déterminer la catégorie si légitime et le besoin de réponse
    email_category = None
    if not is_spam:
        need_response = "need_response: oui" in response_text
        print("need response: ",need_response)
        categories = ["inquiry", "complaint", "thank you", "request", "information"]
        for category in categories:
            if category in response_text:
                email_category = category
                break
    
    
    
    # Retourner les mises à jour d'état
    return {
        "is_spam": is_spam,
        "spam_reason": spam_reason,
        "need_response": need_response,
        "email_category": email_category,
        "messages": [response]
    }

def handle_spam(state: EmailState):
    """Alfred rejette l'email spam avec une note explicative"""
    print(f"Alfred a marqué l'email comme spam. Raison : {state['spam_reason']}")
    print("L'email a été déplacé dans le dossier spam.")
    
    # Nous avons fini de traiter cet email
    return {}

def draft_response(state: EmailState):
    """Alfred rédige une réponse préliminaire ou un résumé pour les emails légitimes"""
    email = state["email"]
    category = state["email_category"] or "general"
    
    # Préparer notre prompt pour le LLM
    data_mail = f"""

    email :
    De : {email['sender']}
    Sujet : {email['subject']}
    Corps : {email['body']}
    
    Cet email a été catégorisé comme : {category}
    """

    if state["need_response"]:
        prompt_situationnel = """En tant qu'Alfred le majordome, 
        rédige une réponse brève et professionnelle que M. Hugg peut réviser et personnaliser avant l'envoi."""
    else:
        prompt_situationnel = """En tant qu'Alfred le majordome, 
        rédige un résumé bref que M. Hugg peut lire pour comprendre le contenu du mail."""
    
    prompt = prompt_situationnel + data_mail
    
    # Appeler le LLM
    messages = [HumanMessage(content=prompt)]
    response = model.invoke(messages,config={"callbacks": [langfuse_handler]})
    
    # Mettre à jour les messages pour le suivi
    new_messages = [
        {"role": "user", "content": prompt},
        {"role": "assistant", "content": response.content}
    ]
    
    # Retourner les mises à jour d'état
    return {
        "email_draft": response.content,
        "messages": new_messages
    }

def notify_mr_hugg(state: EmailState):
    """Alfred informe M. Hugg de l'email et présente le brouillon de réponse"""
    email = state["email"]
    
    print("\n" + "="*50)
    print(f"Monsieur, vous avez reçu un email de {email['sender']}.")
    print(f"Sujet : {email['subject']}")
    print(f"Catégorie : {state['email_category']}")
    if state["need_response"]:
        print("\ncet email à besoin d'être répondu")
        print("\nJ'ai préparé un brouillon de réponse pour votre révision :")
        print("-"*50)

    else:
        print("\nl'email ne nécessite aucune réponse de votre part")
        print("\nvoici un résumé de ce qu'il contient")
        
    print(state["email_draft"])
    print("="*50 + "\n")
    
    # Nous avons fini de traiter cet email
    return {}
    
# Créer le graphe
email_graph = StateGraph(EmailState)

# Ajouter les nœuds
email_graph.add_node("load_email", load_email)
email_graph.add_node("read_email", read_email)
email_graph.add_node("classify_email", classify_email)
email_graph.add_node("tools", ToolNode(tools))
email_graph.add_node("handle_spam", handle_spam)
email_graph.add_node("draft_response", draft_response)
email_graph.add_node("notify_mr_hugg", notify_mr_hugg)

# Commencer les arêtes
email_graph.add_edge(START, "load_email")
# Ajouter les arêtes - définir le flux
#email_graph.add_edge("load_email", "read_email")
email_graph.add_edge("read_email", "classify_email")


# Le routage automatique pour les outils
# Si classify_email génère un "tool_call", tools_condition renvoie vers "tools"
# Sinon, il renvoie vers "route_final"
def route_after_classification(state: EmailState):
    # On vérifie si le dernier message est une demande d'outil
    if hasattr(state["messages"][-1], "tool_calls") and state["messages"][-1].tool_calls:
        return "tools"
    if state["is_spam"]:
        return "spam"
    else:
        return "legitimate"



def route_after_loading(state: EmailState):
    # On vérifie si le dernier message est une demande d'outil
    if hasattr(state["messages"][-1], "tool_calls") and state["messages"][-1].tool_calls:
        print("tools")
        return "tools"
    elif state["email"]:
        print("loaded")
        return "loaded"
    else:
        print("problem")
        return "problem"
    
def route_after_tools(state: EmailState):
    expediteur = state.get("sender")
    return expediteur

# Ajouter l'embranchement conditionnel depuis classify_email
email_graph.add_conditional_edges(
    "classify_email",
    route_after_classification,
    {
        "tools": "tools",
        "spam": "handle_spam",
        "legitimate": "draft_response"
    }
)

email_graph.add_conditional_edges(
    "load_email",
    route_after_loading,
    {
        "tools" : "tools",
        "loaded" : "read_email",
        "problem" : "load_email"
    })

email_graph.add_conditional_edges(
    "tools",
    route_after_tools,
    {
        "load_email" : "load_email",
        "classify_email" : "classify_email"
    }
)

# Ajouter les arêtes finales
email_graph.add_edge("handle_spam", END)
email_graph.add_edge("draft_response", "notify_mr_hugg")
email_graph.add_edge("notify_mr_hugg", END)

# Compiler le graphe
compiled_graph = email_graph.compile()

map = compiled_graph.get_graph().draw_mermaid_png()
with open("mon_graphe.png", "wb") as f:
    f.write(map)

compiled_graph.invoke({
    "email": None,
    "messages": []
})

'''
if __name__ == "__main__":
    # Lancement de la fonction principale
    emails = analyser_emails()
    for i in range(len(emails)):
        compiled_graph.invoke(emails[i])
'''
