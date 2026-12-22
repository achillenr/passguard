"""
Générateur de phrases de passe Diceware en français pour PassGuard.
Basé sur une liste de mots français courants et simples à mémoriser.
"""

import math
import os
import secrets
from typing import List, Optional, Tuple

DEFAULT_NUM_WORDS = 6
DEFAULT_WORDLIST_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "wordlists", "french_diceware.txt"
)

# Liste de mots français courants et faciles à retenir (sans ambiguïté)
FRENCH_WORDS = [
    "abricot", "absent", "acacia", "acajou", "accent", "accord", "achat", "acteur", "actuel", "adieu",
    "adopter", "adresse", "affaire", "affiche", "agneau", "agile", "agiter", "aimant", "ajourer", "alarme",
    "album", "alerte", "algue", "allier", "allure", "amande", "ambiance", "ambre", "ami", "amorce",
    "amour", "ampoule", "amulette", "ananas", "ancre", "anneau", "annuel", "antenne", "antique", "apaiser",
    "apercu", "apiculteur", "apogee", "appareil", "appel", "arbre", "arc", "arcade", "arche", "ardent",
    "argent", "argile", "armoire", "arome", "arpenter", "article", "artiste", "asile", "aspect", "astuce",
    "atelier", "atlas", "atome", "attente", "aubade", "auberge", "audace", "auge", "aurore", "auteur",
    "automne", "autruche", "avalanche", "avenir", "aventure", "avertir", "aviation", "avion", "avocat", "azur",
    "badge", "bagage", "bague", "bahut", "baie", "balai", "balance", "balcon", "baleine", "balise",
    "ballon", "bambou", "banane", "banc", "bandit", "banjo", "banque", "barque", "barrage", "bassin",
    "bataille", "bateau", "baton", "bavard", "bazar", "belette", "berger", "berceau", "besoin", "beton",
    "beurre", "biberon", "bicyclette", "bidon", "bijou", "biscuit", "bison", "bistrot", "blason", "bleuet",
    "bobine", "bocage", "bocal", "boite", "bolide", "bombance", "bonbon", "bonheur", "bonnet", "bordure",
    "bosquet", "botte", "boucle", "bouclier", "bougie", "boulanger", "boule", "bouquet", "bourgeon", "boussole",
    "bouton", "branche", "bravoure", "brebis", "bribes", "brique", "broderie", "bronze", "brosse", "brume",
    "buche", "buffet", "buisson", "bulletin", "bureau", "cabane", "cabine", "cable", "cactus", "cadeau",
    "cahier", "caillou", "calcaire", "calcul", "calepin", "calme", "camera", "camion", "campagne", "canard",
    "canot", "cantine", "canyon", "capsule", "captif", "caravane", "carbone", "caresse", "cargaison", "carnet",
    "carotte", "cascade", "casque", "chameau", "chanson", "chapeau", "charbon", "chariot", "charme", "chasseur",
    "chateau", "chaudron", "chemin", "chemise", "chene", "cheval", "cheveu", "cheville", "chevre", "chiffre",
    "chocolat", "chouette", "cigale", "cigogne", "ciment", "cinema", "cirque", "ciseau", "citron", "cloche",
    "cloture", "clou", "coaltar", "cocarde", "coffre", "coiffe", "colibri", "colline", "combat", "comete",
    "compas", "complexe", "concert", "concombre", "confiance", "confort", "conseil", "conte", "contour", "contrat",
    "copain", "coquille", "corail", "cordage", "corne", "corsaire", "cortege", "costume", "coton", "coucou",
    "coude", "coulisse", "couronne", "courrier", "cousin", "couteau", "couvert", "cratere", "crayon", "creature",
    "creme", "crepe", "cresson", "crevasse", "crevette", "criniere", "cristal", "crochet", "croissant", "cube",
    "cuillere", "cuir", "cuisine", "cuivre", "curieux", "cyclone", "dague", "dame", "danger", "dauphin",
    "debat", "debout", "debut", "decembre", "decor", "decouverte", "defile", "dejeuner", "delice", "demain",
    "dentelle", "depart", "depense", "dessert", "dessin", "destin", "detour", "diamant", "dicton", "diligence",
    "dinosaure", "diplome", "disque", "distant", "divertir", "dizaine", "docteur", "domaine", "domino", "donjon",
    "dossier", "douceur", "douzaine", "dragon", "drapeau", "dresseur", "dromadaire", "dune", "duplicata", "dynamo",
    "echarpe", "echelle", "eclair", "eclat", "ecole", "ecorce", "ecureuil", "edifice", "effigie", "effort",
    "eglantier", "elan", "element", "elephant", "emeraude", "empire", "empereur", "enclos", "enclume", "energie",
    "enfance", "enigme", "ensemble", "entree", "enveloppe", "epice", "epingle", "epoque", "eponge", "equipe",
    "ermite", "espace", "esquisse", "estrade", "etape", "etoile", "etudiant", "evenement", "evocation", "exemple",
    "fabrique", "facade", "fagot", "falaise", "fameux", "famille", "farine", "faucon", "fauteuil", "faveur",
    "feerie", "fenetre", "fermier", "festival", "feuille", "ficelle", "fidelite", "figure", "filet", "filtre",
    "finance", "flacon", "flamme", "fleche", "fleur", "fleuve", "flocon", "flotte", "flute", "foison",
    "fontaine", "foret", "forgeron", "formule", "fortune", "fossile", "foudre", "foulard", "fourmi", "fraise",
    "fregate", "frisson", "fromage", "frontiere", "frugal", "fusee", "fusil", "galaxie", "galerie", "galet",
    "gant", "garage", "gardien", "gateau", "gazelle", "gazon", "geant", "gelule", "gendarme", "generateur",
    "germe", "girafe", "glace", "glaive", "gland", "globe", "gloire", "gluon", "gomme", "gondole",
    "gorille", "gourde", "goutte", "graine", "grandeur", "grange", "granit", "gravure", "grenade", "grenier",
    "grillon", "grotte", "groupe", "guerrier", "guide", "guitare", "habile", "habitat", "hameau", "hamac",
    "hangar", "harpe", "hasard", "hauteur", "helice", "herbe", "herisson", "hermite", "heros", "hibou",
    "histoire", "hiver", "homard", "honneur", "horloge", "horizon", "housse", "huile", "humour", "hutte",
    "iceberg", "icone", "ideal", "iguane", "illusion", "image", "impact", "impasse", "indice", "indigo",
    "insecte", "insigne", "instinct", "institut", "interet", "intrigue", "invention", "iris", "ivoire", "jaguar",
    "jambon", "jardin", "jauge", "jaune", "jeton", "joyau", "jungle", "jupe", "justice", "kayak",
    "kilo", "kimono", "kiosque", "kiwi", "koala", "labyrinthe", "lacet", "lagon", "laine", "laitue",
    "lampe", "lance", "lapin", "laurier", "lavande", "legume", "lentille", "leopard", "levier", "lezard",
    "libellule", "liberte", "licorne", "lievre", "ligne", "limace", "limonade", "lion", "liquide", "liseron",
    "livre", "locomotive", "logis", "londres", "loquet", "loutre", "loup", "luciole", "lumiere", "lune",
    "lunettes", "lutin", "lys", "machine", "macon", "magasin", "magie", "magnolia", "maison", "majestueux",
    "mammouth", "manchot", "mandarine", "manege", "mangue", "manoir", "manteau", "manuel", "marbre", "marche",
    "maree", "marguerite", "marine", "marmite", "marron", "marteau", "masque", "matin", "medaille", "melodie",
    "melon", "memoire", "menhir", "merveille", "message", "metal", "meteorite", "meuble", "michel", "mignon",
    "milieu", "mille", "mimosas", "minute", "mirage", "miroir", "missile", "modele", "moineau", "molecule",
    "monarque", "montagne", "montre", "monument", "mosaique", "moteur", "mouette", "moulin", "mousquetaire", "mouton",
    "musee", "musique", "mystere", "nageur", "nappe", "navet", "navire", "nectar", "neige", "neutron",
    "nenuphar", "nid", "niveau", "nocturne", "noisette", "nomade", "nuage", "nuance", "nuit", "oasis",
    "obelisque", "objet", "obstacle", "ocean", "octobre", "odeur", "oeillet", "oiseau", "olive", "ombre",
    "oncle", "opale", "opera", "orage", "orbite", "orchidee", "ordre", "oreille", "orgue", "origine",
    "ouragan", "ours", "outil", "ouverture", "oxygene", "pacte", "page", "palais", "palette", "palmier",
    "panier", "panneau", "pantalon", "panthere", "papillon", "parapluie", "parcours", "parfum", "parole", "partenaire",
    "passage", "pasteque", "patin", "patrouille", "pause", "pavillon", "paysage", "pecheur", "peinture", "peluche",
    "pendule", "peninsule", "perche", "perle", "perroquet", "petale", "petrole", "phalange", "phare", "phoenix",
    "phoque", "photo", "piano", "pioche", "pionnier", "pirogue", "piscine", "pivoine", "plafond", "plage",
    "planete", "plante", "platane", "pleiade", "plume", "poeme", "poire", "poisson", "polaire", "pomme",
    "pompage", "pont", "portail", "portrait", "posture", "potager", "poulpe", "poussin", "prairie", "precieux",
    "premier", "prince", "prisme", "prison", "professeur", "projet", "promesse", "pyramide", "quai", "quartz",
    "quatorze", "quatre", "quille", "quittance", "rabais", "racine", "radar", "radeau", "radio", "radis",
    "rade", "rafale", "raisin", "rampe", "randonnee", "rapide", "ravin", "rayon", "recit", "recolte",
    "record", "reflet", "refuge", "regard", "registre", "regle", "reine", "relais", "renard", "repere",
    "requin", "reserve", "resine", "ressort", "retour", "reunion", "reve", "reveil", "rideau", "rivage",
    "riviere", "robot", "rocher", "roi", "romarin", "ronde", "roseau", "rosette", "roue", "route",
    "ruban", "rubis", "ruche", "ruisseau", "sable", "sablier", "sabre", "sagesse", "saison", "salade",
    "salle", "salut", "sanglier", "satellite", "saut", "sauvage", "savane", "savoir", "scarabee", "sceau",
    "science", "scorpion", "sculpture", "secret", "seigle", "semaine", "sentier", "serpent", "serrure", "service",
    "sifflet", "signal", "silence", "sillage", "sirene", "sirop", "ski", "socle", "soleil", "sommet",
    "sonate", "sorcier", "sortie", "source", "souris", "soutien", "spatule", "spectacle", "spirale", "sport",
    "square", "statue", "steppe", "stylo", "sucre", "sud", "sujet", "support", "surface", "surprise",
    "symbole", "tableau", "tablier", "tambour", "tamis", "taniere", "tapis", "taureau", "temple", "tempete",
    "temps", "tennis", "terrasse", "territoire", "theatre", "tigre", "timbre", "tissu", "titre", "toile",
    "toiture", "tomate", "tonneau", "torche", "torrent", "tortue", "tourbillon", "tournoi", "tracteur", "train",
    "trajet", "tramway", "tresor", "triangle", "tribune", "trident", "trio", "triomphe", "tulipe", "tunnel",
    "turbine", "typhon", "unanimite", "univers", "urgence", "usine", "vague", "vaisseau", "valise", "vallee",
    "vapeur", "vase", "vedette", "vegetal", "velo", "velours", "vent", "verger", "vernis", "verre",
    "veste", "viaduc", "vibraphone", "victoire", "village", "violon", "vipere", "virtuose", "vision", "visite",
    "vitrail", "voile", "volcan", "voyage", "wagon", "xylophone", "yacht", "zebre", "zenith", "zone"
]


# Liste complémentaire de mots français accentués (optionnelle : include_accents=True)
FRENCH_WORDS_ACCENTED = [
    "abîme", "accélérateur", "aérogare", "alambiqué", "algèbre", "allégorie", "améthyste", "anémone",
    "apogée", "archéologie", "arôme", "athlète", "aubépine", "bâton", "bénéfice", "béton",
    "bibliothèque", "boîte", "brèche", "brûlure", "bûche", "câble", "caméléon", "canapé",
    "caractère", "cédille", "céleste", "céréale", "château", "chêne", "chèvre", "chimère",
    "clémentine", "clôture", "colère", "comète", "congrès", "contrôle", "cortège", "cratère",
    "crème", "crêpe", "crinière", "cuillère", "décembre", "décor", "défilé", "déjeuner",
    "délice", "dépense", "diplôme", "dôme", "écharpe", "échelle", "éclair", "éclat",
    "école", "écorce", "écureuil", "édifice", "élégance", "élément", "éléphant", "émeraude",
    "énergie", "énigme", "entrée", "épice", "épingle", "époque", "éponge", "équipe",
    "étape", "étoile", "étudiant", "événement", "fée", "féerie", "fenêtre", "fidélité",
    "flèche", "forêt", "frégate", "frontière", "fusée", "galère", "gâteau", "géant",
    "gélule", "générateur", "goéland", "grâce", "guêpe", "hélice", "hérisson", "héros",
    "icône", "idéal", "île", "intérêt", "labyrinthe", "légume", "léopard", "lézard",
    "liberté", "lièvre", "lumière", "maçon", "manège", "marée", "médaille", "mélodie",
    "mémoire", "météorite", "modèle", "molécule", "mosaïque", "musée", "mystère", "nénuphar",
    "obélisque", "océan", "opéra", "orchidée", "oxygène", "pastèque", "pêcheur", "péninsule",
    "pétale", "pétrole", "phénomène", "pièce", "planète", "poème", "poésie", "précieux",
    "privilège", "problème", "progrès", "pyramide", "récit", "récolte", "règle", "réserve",
    "résine", "réunion", "rêve", "réveil", "rivière", "saisonnière", "scarabée", "sirène",
    "solennité", "sphère", "stratégie", "symmétrie", "tanière", "tempête", "théâtre", "thème",
    "trésor", "trèfle", "unanimité", "vallée", "végétal", "vélo", "vipère", "zénith",
]


def load_diceware_wordlist(
    wordlist_path: Optional[str] = None,
    include_accents: bool = False,
) -> List[str]:
    """
    Charge une liste Diceware externe (format '11111\\tmot' ou un mot par ligne).
    Si aucun fichier externe n'est présent, utilise la liste intégrée FRENCH_WORDS
    (enrichie avec FRENCH_WORDS_ACCENTED si include_accents=True).
    """
    target_path = wordlist_path or DEFAULT_WORDLIST_PATH
    words: List[str] = []

    if target_path and os.path.exists(target_path):
        try:
            with open(target_path, "r", encoding="utf-8") as f:
                for line in f:
                    raw = line.strip()
                    if not raw or raw.startswith("#"):
                        continue
                    parts = raw.split()
                    word = parts[-1] if len(parts) >= 2 else parts[0]
                    if word:
                        words.append(word)
        except Exception:
            words = []

    if not words:
        words = list(FRENCH_WORDS)
        if include_accents:
            words.extend(FRENCH_WORDS_ACCENTED)
    elif include_accents:
        words.extend(FRENCH_WORDS_ACCENTED)

    # Déduplication tout en préservant l'ordre
    return list(dict.fromkeys(words))


def generate_passphrase(
    num_words: int = DEFAULT_NUM_WORDS,
    separator: str = "-",
    capitalize_words: bool = False,
    include_number: bool = False,
    include_accents: bool = False,
    wordlist_path: Optional[str] = None,
) -> Tuple[str, float]:
    """
    Génère une phrase de passe Diceware en français.
    Par défaut, génère 6 mots sans accents (compatible AZERTY/QWERTY/mobile/SSH).
    Utilise automatiquement `core/wordlists/french_diceware.txt` s'il est présent.
    Retourne (passphrase, entropy_bits).
    """
    if num_words < 3:
        raise ValueError("Le nombre minimal de mots est de 3.")

    wordlist = load_diceware_wordlist(wordlist_path=wordlist_path, include_accents=include_accents)
    if len(wordlist) < 2:
        raise ValueError("La liste de mots Diceware est invalide ou trop courte.")

    chosen_words = [secrets.choice(wordlist) for _ in range(num_words)]

    if capitalize_words:
        chosen_words = [w.capitalize() for w in chosen_words]

    if include_number:
        # Ajoute un nombre aléatoire entre 10 et 99
        rand_num = str(secrets.randbelow(90) + 10)
        insert_idx = secrets.randbelow(num_words + 1)
        chosen_words.insert(insert_idx, rand_num)

    passphrase = separator.join(chosen_words)

    # Calcul de l'entropie théorique sur la taille réelle du dictionnaire chargé
    entropy = num_words * math.log2(len(wordlist))
    if include_number:
        entropy += math.log2(90)

    return passphrase, entropy
