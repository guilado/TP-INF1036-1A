
# ============================================================
# ÉTAPE 1 - IMPORTER ET CHARGER LES DONNÉES
# ============================================================

# 1. Importer les outils nécessaires
import pandas as pd
from pathlib import Path
import numpy as np

# 2. Définir le chemin du projet
# Cela permet à Python de retrouver le dossier principal.
DOSSIER_PROJET = Path(__file__).resolve().parent.parent

# 3. Définir le chemin du dossier contenant les fichiers CSV
DOSSIER_DATA = DOSSIER_PROJET / "data"

# 4. Charger les trois fichiers CSV


# actifs 
assets = pd.read_csv(
    DOSSIER_DATA / "assets.csv",
    sep=";",
    encoding="utf-8-sig"
)

# cve
cves = pd.read_csv(
    DOSSIER_DATA / "cves.csv",
    sep=";",
    encoding="utf-8-sig"
)

# occurrences
occurrences = pd.read_csv(
    DOSSIER_DATA / "occurrences.csv",
    sep=";",
    encoding="utf-8-sig"
)

# 5. Nettoyer les noms des colonnes
# On retire les espaces inutiles au début et à la fin.
assets.columns = assets.columns.str.strip()
cves.columns = cves.columns.str.strip()
occurrences.columns = occurrences.columns.str.strip()

# 6. Afficher le nombre de lignes et les colonnes de chaque fichier
print("\n========== FICHIER DES ACTIFS ==========")
print("Nombre de lignes :", len(assets))
print("Colonnes :", assets.columns.tolist())

print("\n========== FICHIER DES CVE ==========")
print("Nombre de lignes :", len(cves))
print("Colonnes :", cves.columns.tolist())

print("\n========== FICHIER DES OCCURRENCES ==========")
print("Nombre de lignes :", len(occurrences))
print("Colonnes :", occurrences.columns.tolist())




# ============================================================
# ÉTAPE 2 - VÉRIFIER LA QUALITÉ DES DONNÉES
# ============================================================

# 1. Vérifier les identifiants en double

print("\n========== VÉRIFICATION DES DOUBLONS ==========")

print("Actifs en double :", assets["asset_id"].duplicated().sum())
print("CVE en double :", cves["cve_id"].duplicated().sum())
print("Occurrences en double :", occurrences["occurrence_id"].duplicated().sum())


# 2. Vérifier les informations manquantes

print("\n========== INFORMATIONS MANQUANTES ==========")

print("Valeurs manquantes dans assets :")
print(assets.isnull().sum())

print("\nValeurs manquantes dans cves :")
print(cves.isnull().sum())

print("\nValeurs manquantes dans occurrences :")
print(occurrences.isnull().sum())


# 3. Vérifier si les actifs des occurrences existent

actifs_existants = set(assets["asset_id"])

actifs_utilises = set(occurrences["asset_id"])

actifs_inconnus = actifs_utilises - actifs_existants

print("\n========== VÉRIFICATION DES ACTIFS ==========")
print("Actifs inconnus :", actifs_inconnus)


# 4. Vérifier si les CVE des occurrences existent

cves_existantes = set(cves["cve_id"])

cves_utilisees = set(occurrences["cve_id"])

cves_inconnues = cves_utilisees - cves_existantes

print("\n========== VÉRIFICATION DES CVE ==========")
print("CVE inconnues :", cves_inconnues)





# ============================================================
# ÉTAPE 3 - FUSIONNER LES TROIS FICHIERS
# ============================================================

# 1. Ajouter les informations des actifs aux occurrences

donnees = occurrences.merge(
    assets,
    on="asset_id",
    how="left"
)

# 2. Ajouter les informations des CVE

donnees = donnees.merge(
    cves,
    on="cve_id",
    how="left"
)

# 3. Afficher le nombre de lignes du tableau final

print("\n========== TABLEAU COMPLET ==========")
print("Nombre de lignes :", len(donnees))

# 4. Afficher quelques colonnes importantes

print("\nAperçu des données fusionnées :")

print(donnees[
    [
        "occurrence_id",
        "asset_id",
        "nom",
        "cve_id",
        "cvss",
        "criticite",
        "exposition",
        "perte_simulee"
    ]
].head(10))




# ============================================================
# ÉTAPE 4 - EXAMINER LES CRITÈRES DE RISQUE
# ============================================================

print("\n========== CRITÈRES DE RISQUE ==========")

print("\nScores CVSS :")
print(donnees["cvss"].describe())

print("\nCriticité des actifs :")
print(donnees["criticite"].describe())

print("\nExposition des actifs :")
print(donnees["exposition"].value_counts().sort_index())



# ============================================================
# ÉTAPE 5 - NORMALISER LES CRITÈRES DE RISQUE
# ============================================================

# 1. Normaliser le score CVSS sur 100
donnees["cvss_normalise"] = donnees["cvss"] * 10

# 2. Normaliser la criticité sur 100
donnees["criticite_normalisee"] = (
    (donnees["criticite"] - 1) / 9
) * 100

# 3. Normaliser l'exposition sur 100
donnees["exposition_normalisee"] = (
    (donnees["exposition"] - 1) / 4
) * 100

# 4. Afficher les résultats pour vérification
print("\n========== CRITÈRES NORMALISÉS ==========")

print(donnees[
    [
        "occurrence_id",
        "cvss_normalise",
        "criticite_normalisee",
        "exposition_normalisee"
    ]
].head(10))


# ============================================================
# ÉTAPE 6 - CALCULER LE SCORE MULTICRITÈRE (STRATÉGIE B)
# ============================================================

# Combiner les trois critères selon leurs pondérations
donnees["score_B"] = (
    0.50 * donnees["cvss_normalise"]
    + 0.30 * donnees["criticite_normalisee"]
    + 0.20 * donnees["exposition_normalisee"]
)

# Afficher les résultats
print("\n========== SCORE MULTICRITÈRE - STRATÉGIE B ==========")

print(donnees[
    [
        "occurrence_id",
        "cvss_normalise",
        "criticite_normalisee",
        "exposition_normalisee",
        "score_B"
    ]
].head(10))



# ==========================================
# ÉTAPE 7 : CLASSEMENT DES DEUX STRATÉGIES
# ==========================================

# Stratégie A : classement selon le CVSS uniquement
# La vulnérabilité avec le CVSS le plus élevé passe en premier.
# En cas d'égalité, on utilise l'identifiant de l'occurrence.

classement_A = donnees.sort_values(
    by=["cvss", "occurrence_id"],
    ascending=[False, True]
).copy()

classement_A["rang_A"] = range(1, len(classement_A) + 1)


# Stratégie B : classement selon le score multicritère
# On utilise le score B, puis le CVSS en cas d'égalité.
# Si les deux sont égaux, on utilise l'identifiant de l'occurrence.

classement_B = donnees.sort_values(
    by=["score_B", "cvss", "occurrence_id"],
    ascending=[False, False, True]
).copy()

classement_B["rang_B"] = range(1, len(classement_B) + 1)


# Afficher les 10 premières vulnérabilités de la stratégie A

print("\n========== TOP 10 - STRATÉGIE A ==========")

print(
    classement_A[
        ["rang_A", "occurrence_id", "asset_id", "cve_id", "cvss"]
    ].head(10).to_string(index=False)
)


# Afficher les 10 premières vulnérabilités de la stratégie B

print("\n========== TOP 10 - STRATÉGIE B ==========")

print(
    classement_B[
        [
            "rang_B",
            "occurrence_id",
            "asset_id",
            "cve_id",
            "cvss",
            "criticite",
            "exposition",
            "score_B"
        ]
    ].head(10).to_string(index=False)
)


# ============================================================
# ÉTAPE 8 - CALCULER LE RISQUE DE RÉFÉRENCE
# ============================================================

# 1. Définir la graine aléatoire
# Elle permet de reproduire les mêmes résultats à chaque exécution.
GRAINE = 42

generateur = np.random.default_rng(GRAINE)


# 2. Calculer la probabilité de base d'exploitation
# Le CVSS est utilisé pour simuler une probabilité croissante.
donnees["probabilite_base"] = (
    0.10 + (donnees["cvss"] / 10) * 0.80
)


# 3. Ajouter une variation aléatoire
# Cette variation représente l'incertitude de la simulation.
variation = generateur.uniform(
    -0.05,
    0.05,
    size=len(donnees)
)

donnees["probabilite_exploitation"] = (
    donnees["probabilite_base"] + variation
)


# 4. S'assurer que les probabilités restent entre 0 et 1
donnees["probabilite_exploitation"] = (
    donnees["probabilite_exploitation"].clip(0, 1)
)


# 5. Calculer le risque de référence
# Risque = perte financière simulée x probabilité d'exploitation.
donnees["risque_reference"] = (
    donnees["perte_simulee"]
    * donnees["probabilite_exploitation"]
)


# 6. Vérifier les résultats
print("\n========== VÉRIFICATION DU RISQUE DE RÉFÉRENCE ==========")

print(
    "Nombre d'occurrences :",
    len(donnees)
)

print(
    "Probabilité minimale :",
    donnees["probabilite_exploitation"].min()
)

print(
    "Probabilité maximale :",
    donnees["probabilite_exploitation"].max()
)

print(
    "Valeurs manquantes :",
    donnees["risque_reference"].isnull().sum()
)


# 7. Afficher les risques calculés
print("\n========== RISQUE DE RÉFÉRENCE ==========")

print(
    donnees[
        [
            "occurrence_id",
            "asset_id",
            "cvss",
            "perte_simulee",
            "probabilite_exploitation",
            "risque_reference"
        ]
    ].head(10).to_string(index=False)
)




# ============================================================
# ÉTAPE 9 - ÉVALUER LES DEUX STRATÉGIES AVEC UN BUDGET DE 10
# ============================================================

# 1. Définir le budget de correction
BUDGET = 10


# 2. Identifier les occurrences critiques
# On considère comme critiques les occurrences dont le
# risque de référence se situe dans les 25 % les plus élevés.

seuil_critique = donnees["risque_reference"].quantile(0.75)

donnees["cas_critique"] = (
    donnees["risque_reference"] >= seuil_critique
)


# 3. Ajouter le risque de référence aux deux classements
# Les classements A et B ont été créés avant l'étape 8.
# On récupère donc les nouvelles informations par occurrence.

informations_risque = donnees[
    ["occurrence_id", "risque_reference", "cas_critique"]
]

classement_A = classement_A.drop(
    columns=["risque_reference", "cas_critique"],
    errors="ignore"
).merge(
    informations_risque,
    on="occurrence_id",
    how="left"
)

classement_B = classement_B.drop(
    columns=["risque_reference", "cas_critique"],
    errors="ignore"
).merge(
    informations_risque,
    on="occurrence_id",
    how="left"
)


# 4. Sélectionner les 10 premières occurrences de chaque stratégie

selection_A = classement_A.head(BUDGET).copy()
selection_B = classement_B.head(BUDGET).copy()


# 5. Définir une fonction pour calculer les indicateurs

def evaluer_strategie(selection, donnees):

    # Risque total avant correction
    risque_total = donnees["risque_reference"].sum()

    # Risque associé aux occurrences sélectionnées
    risque_corrige = selection["risque_reference"].sum()

    # Risque restant après correction
    risque_residuel = risque_total - risque_corrige

    # Nombre de cas critiques sélectionnés
    cas_critiques_selectionnes = selection["cas_critique"].sum()

    # Nombre total de cas critiques
    nombre_cas_critiques = donnees["cas_critique"].sum()

    # Pourcentage de couverture des cas critiques
    couverture_critique = (
        cas_critiques_selectionnes / nombre_cas_critiques * 100
        if nombre_cas_critiques > 0 else 0
    )

    # Nombre d'actifs différents concernés
    diversite_actifs = selection["asset_id"].nunique()

    return {
        "occurrences_corrigees": len(selection),
        "risque_total_initial": risque_total,
        "risque_corrige": risque_corrige,
        "risque_residuel": risque_residuel,
        "cas_critiques_couverts": cas_critiques_selectionnes,
        "nombre_cas_critiques": nombre_cas_critiques,
        "couverture_critique_pct": couverture_critique,
        "diversite_actifs": diversite_actifs
    }


# 6. Évaluer les deux stratégies

resultats_A = evaluer_strategie(selection_A, donnees)
resultats_B = evaluer_strategie(selection_B, donnees)


# 7. Présenter les résultats dans un tableau

comparaison_budget = pd.DataFrame(
    [resultats_A, resultats_B],
    index=["Strategie A - CVSS", "Strategie B - Multicritere"]
)

print("\n========== ÉVALUATION AVEC UN BUDGET DE 10 ==========")
print(comparaison_budget.to_string())


# 8. Afficher les occurrences sélectionnées

print("\n========== OCCURRENCES SÉLECTIONNÉES PAR A ==========")
print(
    selection_A[
        ["occurrence_id", "asset_id", "cvss", "risque_reference"]
    ].to_string(index=False)
)

print("\n========== OCCURRENCES SÉLECTIONNÉES PAR B ==========")
print(
    selection_B[
        ["occurrence_id", "asset_id", "cvss", "score_B", "risque_reference"]
    ].to_string(index=False)
)



# ============================================================
# ÉTAPE 10 - PRÉPARER LES TROIS SCÉNARIOS D'ENTREPRISE
# ============================================================

# 1. Scénario de référence
scenario_1 = donnees.copy()


# 2. Scénario d'augmentation de l'exposition
scenario_2 = donnees.copy()

modifications_exposition = {
    "A07": 4,
    "A12": 4,
    "A04": 5
}

scenario_2["exposition"] = scenario_2["asset_id"].map(
    modifications_exposition
).fillna(scenario_2["exposition"])


# 3. Scénario de modification de la criticité
# et d'augmentation du coût horaire
scenario_3 = donnees.copy()

modifications_criticite = {
    "A02": 10,
    "A12": 9,
    "A06": 7
}

scenario_3["criticite"] = scenario_3["asset_id"].map(
    modifications_criticite
).fillna(scenario_3["criticite"])


# Le coût horaire double pour A02, A12 et A06.
actifs_cout_double = ["A02", "A12", "A06"]

scenario_3.loc[
    scenario_3["asset_id"].isin(actifs_cout_double),
    "cout horaire"
] *= 2

# Recalculer la perte simulée après le changement de coût.
scenario_3["perte_simulee"] = (
    scenario_3["cout horaire"]
    * scenario_3["duree heure"]
)


# 4. Fonction pour recalculer le score de la stratégie B
def recalculer_score_B(scenario):

    scenario = scenario.copy()

    scenario["criticite_normalisee"] = (
        (scenario["criticite"] - 1) / 9
    ) * 100

    scenario["exposition_normalisee"] = (
        (scenario["exposition"] - 1) / 4
    ) * 100

    scenario["score_B"] = (
        0.50 * scenario["cvss_normalise"]
        + 0.30 * scenario["criticite_normalisee"]
        + 0.20 * scenario["exposition_normalisee"]
    )

    return scenario


# 5. Recalculer les scores B pour les trois scénarios
scenario_1 = recalculer_score_B(scenario_1)
scenario_2 = recalculer_score_B(scenario_2)
scenario_3 = recalculer_score_B(scenario_3)


# 6. Vérifier les scénarios
print("\n========== VÉRIFICATION DES SCÉNARIOS ==========")

print("\nScénario 1 - Référence")
print("Nombre d'occurrences :", len(scenario_1))

print("\nScénario 2 - Augmentation de l'exposition")
print(
    scenario_2[
        ["asset_id", "exposition", "score_B"]
    ].drop_duplicates(subset="asset_id")
    .sort_values("asset_id").to_string(index=False)
)

print("\nScénario 3 - Criticité et coût horaire modifiés")
print(
    scenario_3[
        [
            "asset_id",
            "criticite",
            "cout horaire",
            "duree heure",
            "perte_simulee",
            "score_B"
        ]
    ].drop_duplicates(subset="asset_id")
    .sort_values("asset_id").to_string(index=False)
)



# ============================================================
# ÉTAPE 11 - RECALCULER LES CLASSEMENTS POUR CHAQUE SCÉNARIO
# ============================================================

# 1. Recalculer le risque de référence du scénario 3
# Les probabilités restent identiques, mais les pertes changent.

scenario_3["risque_reference"] = (
    scenario_3["perte_simulee"]
    * scenario_3["probabilite_exploitation"]
)


# 2. Créer une fonction pour produire les deux classements
def creer_classements(scenario):

    # Stratégie A : classement selon le CVSS
    classement_A = scenario.sort_values(
        by=["cvss", "occurrence_id"],
        ascending=[False, True]
    ).copy()

    classement_A["rang_A"] = range(
        1, len(classement_A) + 1
    )

    # Stratégie B : classement selon le score multicritère
    classement_B = scenario.sort_values(
        by=["score_B", "cvss", "occurrence_id"],
        ascending=[False, False, True]
    ).copy()

    classement_B["rang_B"] = range(
        1, len(classement_B) + 1
    )

    return classement_A, classement_B


# 3. Produire les classements des trois scénarios
classement_A_1, classement_B_1 = creer_classements(scenario_1)

classement_A_2, classement_B_2 = creer_classements(scenario_2)

classement_A_3, classement_B_3 = creer_classements(scenario_3)


# 4. Afficher les dix premières occurrences de chaque stratégie
def afficher_top10(nom_scenario, classement_A, classement_B):

    print(f"\n========== {nom_scenario} ==========")

    print("\nTOP 10 - STRATÉGIE A")
    print(
        classement_A[
            ["rang_A", "occurrence_id", "asset_id", "cvss"]
        ].head(10).to_string(index=False)
    )

    print("\nTOP 10 - STRATÉGIE B")
    print(
        classement_B[
            [
                "rang_B",
                "occurrence_id",
                "asset_id",
                "cvss",
                "criticite",
                "exposition",
                "score_B"
            ]
        ].head(10).to_string(index=False)
    )


# 5. Afficher les résultats
afficher_top10(
    "SCÉNARIO 1 - RÉFÉRENCE",
    classement_A_1,
    classement_B_1
)

afficher_top10(
    "SCÉNARIO 2 - AUGMENTATION DE L'EXPOSITION",
    classement_A_2,
    classement_B_2
)

afficher_top10(
    "SCÉNARIO 3 - CRITICITÉ ET COÛT MODIFIÉS",
    classement_A_3,
    classement_B_3
)


# ============================================================
# ÉTAPE 12 - ÉVALUER LES TROIS SCÉNARIOS
# ============================================================

# 1. Définir le budget
BUDGET = 10


# 2. Fonction d'évaluation d'une stratégie
def evaluer_scenario(classement, scenario):

    # Déterminer les cas critiques du scénario
    seuil_critique = scenario["risque_reference"].quantile(0.75)

    occurrences_critiques = scenario.loc[
        scenario["risque_reference"] >= seuil_critique,
        "occurrence_id"
    ]

    # Sélectionner les 10 premières occurrences
    selection = classement.head(BUDGET).copy()

    # Identifier les cas critiques sélectionnés
    selection["cas_critique"] = (
        selection["occurrence_id"].isin(occurrences_critiques)
    )

    # Calculer les indicateurs
    risque_total = scenario["risque_reference"].sum()

    risque_corrige = selection["risque_reference"].sum()

    risque_residuel = risque_total - risque_corrige

    cas_critiques_couverts = selection["cas_critique"].sum()

    nombre_cas_critiques = len(occurrences_critiques)

    couverture_critique = (
        cas_critiques_couverts / nombre_cas_critiques * 100
        if nombre_cas_critiques > 0 else 0
    )

    diversite_actifs = selection["asset_id"].nunique()

    return {
        "occurrences_corrigees": len(selection),
        "risque_total_initial": risque_total,
        "risque_corrige": risque_corrige,
        "risque_residuel": risque_residuel,
        "cas_critiques_couverts": cas_critiques_couverts,
        "nombre_cas_critiques": nombre_cas_critiques,
        "couverture_critique_pct": couverture_critique,
        "diversite_actifs": diversite_actifs
    }


# 3. Évaluer les deux stratégies dans chaque scénario

resultats_scenarios = {}

# Scénario 1
resultats_scenarios["Scénario 1 - Référence A"] = (
    evaluer_scenario(classement_A_1, scenario_1)
)

resultats_scenarios["Scénario 1 - Référence B"] = (
    evaluer_scenario(classement_B_1, scenario_1)
)

# Scénario 2
resultats_scenarios["Scénario 2 - Exposition A"] = (
    evaluer_scenario(classement_A_2, scenario_2)
)

resultats_scenarios["Scénario 2 - Exposition B"] = (
    evaluer_scenario(classement_B_2, scenario_2)
)

# Scénario 3
resultats_scenarios["Scénario 3 - Criticité A"] = (
    evaluer_scenario(classement_A_3, scenario_3)
)

resultats_scenarios["Scénario 3 - Criticité B"] = (
    evaluer_scenario(classement_B_3, scenario_3)
)


# 4. Créer un tableau comparatif
comparaison_scenarios = pd.DataFrame(
    resultats_scenarios
).T

print("\n========== COMPARAISON DES TROIS SCÉNARIOS ==========")

print(comparaison_scenarios.to_string())




# ============================================================
# ÉTAPE 14 - RÉPÉTER LES SIMULATIONS AVEC 30 GRAINES
# ============================================================

# 1. Définir les graines aléatoires
GRAINES = range(42, 72)


# 2. Fonction d'évaluation pour une graine donnée
def evaluer_avec_graine(classement, scenario, graine):

    scenario_eval = scenario.copy()

    # Générer de nouvelles probabilités d'exploitation
    generateur = np.random.default_rng(graine)

    scenario_eval["probabilite_base"] = (
        0.10 + (scenario_eval["cvss"] / 10) * 0.80
    )

    variation = generateur.uniform(
        -0.05, 0.05, size=len(scenario_eval)
    )

    scenario_eval["probabilite_exploitation"] = (
        scenario_eval["probabilite_base"] + variation
    ).clip(0, 1)

    # Recalculer le risque de référence
    scenario_eval["risque_reference"] = (
        scenario_eval["perte_simulee"]
        * scenario_eval["probabilite_exploitation"]
    )

    # Identifier les cas critiques de cette simulation
    seuil_critique = (
        scenario_eval["risque_reference"].quantile(0.75)
    )

    occurrences_critiques = scenario_eval.loc[
        scenario_eval["risque_reference"] >= seuil_critique,
        "occurrence_id"
    ]

    # Associer le nouveau risque aux occurrences classées
    risques = scenario_eval.set_index(
        "occurrence_id"
    )["risque_reference"]

    selection = classement.head(BUDGET).copy()

    selection["risque_reference"] = (
        selection["occurrence_id"].map(risques)
    )

    selection["cas_critique"] = (
        selection["occurrence_id"].isin(occurrences_critiques)
    )

    # Calculer les indicateurs
    risque_total = scenario_eval["risque_reference"].sum()

    risque_corrige = selection["risque_reference"].sum()

    risque_residuel = risque_total - risque_corrige

    cas_critiques_couverts = selection["cas_critique"].sum()

    nombre_cas_critiques = len(occurrences_critiques)

    couverture_critique = (
        cas_critiques_couverts / nombre_cas_critiques * 100
        if nombre_cas_critiques > 0 else 0
    )

    diversite_actifs = selection["asset_id"].nunique()

    return {
        "occurrences_corrigees": len(selection),
        "risque_total_initial": risque_total,
        "risque_corrige": risque_corrige,
        "risque_residuel": risque_residuel,
        "cas_critiques_couverts": cas_critiques_couverts,
        "nombre_cas_critiques": nombre_cas_critiques,
        "couverture_critique_pct": couverture_critique,
        "diversite_actifs": diversite_actifs
    }


# 3. Préparer les six combinaisons à évaluer
configurations = [
    ("Scénario 1 - Référence", "A", classement_A_1, scenario_1),
    ("Scénario 1 - Référence", "B", classement_B_1, scenario_1),

    ("Scénario 2 - Exposition", "A", classement_A_2, scenario_2),
    ("Scénario 2 - Exposition", "B", classement_B_2, scenario_2),

    ("Scénario 3 - Criticité", "A", classement_A_3, scenario_3),
    ("Scénario 3 - Criticité", "B", classement_B_3, scenario_3)
]


# 4. Exécuter les 30 répétitions
resultats_30 = []

for graine in GRAINES:

    for nom_scenario, strategie, classement, scenario in configurations:

        mesures = evaluer_avec_graine(
            classement,
            scenario,
            graine
        )

        mesures["graine"] = graine
        mesures["scenario"] = nom_scenario
        mesures["strategie"] = strategie

        resultats_30.append(mesures)


# 5. Transformer les résultats en tableau
resultats_30_df = pd.DataFrame(resultats_30)

print("\n========== RÉSULTATS DES 30 SIMULATIONS ==========")
print("Nombre de simulations :", len(GRAINES))
print("Nombre de résultats :", len(resultats_30_df))

print("\nAperçu des résultats :")
print(resultats_30_df.head(12).to_string(index=False))


# 6. Calculer les moyennes et les écarts-types
colonnes_a_analyser = [
    "risque_residuel",
    "risque_corrige",
    "couverture_critique_pct",
    "diversite_actifs"
]

resume_30 = (
    resultats_30_df
    .groupby(["scenario", "strategie"])[colonnes_a_analyser]
    .agg(["mean", "std"])
)

print("\n========== MOYENNES ET ÉCARTS-TYPES ==========")
print(resume_30.to_string())

jhvcxfzsrzxytugb