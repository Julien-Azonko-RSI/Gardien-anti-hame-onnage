from __future__ import annotations

import streamlit as st
from core.analyzer import analyze_eml
from core.scoring import score_analysis
from reporting.export import report_json

st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="wide")
st.title("🛡️ PhishGuard")
st.caption("Gardien anti-hameçonnage — analyse locale et statique des courriels EML")
st.warning("Outil d'aide au triage. N'ouvrez pas un message suspect dans votre client mail pour l'analyser ; importez son fichier .eml.")

uploaded = st.file_uploader("Importer un courriel au format .eml", type=["eml"])
if uploaded:
    try:
        raw = uploaded.getvalue()
        analysis = analyze_eml(raw)
        assessment = score_analysis(analysis)
        st.session_state["analysis"] = analysis
        st.session_state["assessment"] = assessment
        st.success("Analyse locale terminée.")
    except Exception as exc:
        st.error(f"Impossible d'analyser ce fichier EML : {exc}")

analysis = st.session_state.get("analysis")
assessment = st.session_state.get("assessment")

if analysis and assessment:
    tab_investigation, tab_auth, tab_indicators, tab_report = st.tabs(
        ["Investigation", "Authentification", "Indicateurs", "Rapport"]
    )

    with tab_investigation:
        left, right = st.columns(2)
        left.metric("Score de risque", f'{assessment["score"]}/100')
        right.metric("Verdict indicatif", assessment["verdict"])
        st.subheader("Informations du message")
        st.write("**Objet :**", analysis["subject"] or "Non renseigné")
        st.write("**Expéditeur :**", analysis["from"] or "Non renseigné")
        st.write("**Reply-To :**", analysis["reply_to"] or "Non renseigné")
        st.write("**Date :**", analysis["date"] or "Non renseignée")
        st.subheader("Signaux retenus")
        if assessment["findings"]:
            st.dataframe(assessment["findings"], use_container_width=True, hide_index=True)
        else:
            st.info("Aucun signal de la grille actuelle n'a été détecté. Cela ne garantit pas que le message est légitime.")
        st.caption(assessment["disclaimer"])

    with tab_auth:
        st.subheader("Résultats déclarés dans les en-têtes")
        st.code(analysis["authentication_results"] or "Aucun Authentication-Results détecté.")
        st.write("**Received-SPF :**")
        st.code(analysis["received_spf"] or "Aucun Received-SPF détecté.")
        st.info(analysis["authentication_note"])
        st.caption("PhishGuard ne réalise pas de validation cryptographique DKIM et ne contacte pas de serveur DNS.")

    with tab_indicators:
        st.subheader("URL extraites")
        if analysis["urls"]:
            st.dataframe(analysis["urls"], use_container_width=True, hide_index=True)
        else:
            st.info("Aucune URL détectée.")
        st.subheader("Pièces jointes")
        if analysis["attachments"]:
            st.dataframe(analysis["attachments"], use_container_width=True, hide_index=True)
        else:
            st.info("Aucune pièce jointe détectée.")
        st.subheader("Termes d'urgence")
        st.write(", ".join(analysis["urgency_terms"]) if analysis["urgency_terms"] else "Aucun terme de la liste détecté.")
        st.subheader("Extrait textuel")
        st.text(analysis["body_excerpt"] or "Aucun contenu textuel exploitable.")

    with tab_report:
        st.subheader("Rapport d'investigation")
        payload = report_json(analysis, assessment)
        st.download_button(
            "Télécharger le rapport JSON",
            data=payload,
            file_name="phishguard-report.json",
            mime="application/json",
        )
        st.json({"score": assessment["score"], "verdict": assessment["verdict"], "findings": assessment["findings"]})
else:
    st.info("Importe un fichier .eml pour commencer une investigation.")
    st.markdown("""
    **Les quatre espaces de travail**
    - Investigation : contexte du message et verdict indicatif.
    - Authentification : lecture prudente des en-têtes SPF, DKIM et DMARC déclarés.
    - Indicateurs : URL, pièces jointes, termes d'urgence.
    - Rapport : export JSON des éléments observés.
    """)
