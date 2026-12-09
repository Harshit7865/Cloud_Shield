"""Very small admin gate for the dashboard. Password comes from ADMIN_PASSWORD env var
(never stored in code or database). Empty password = local demo mode (everyone is admin)."""
import hmac
import os

import streamlit as st


def _password():
    return os.getenv("ADMIN_PASSWORD", "")


def is_admin():
    return True if not _password() else st.session_state.get("is_admin", False)


def sidebar_login():
    st.sidebar.divider()
    if not _password():
        st.sidebar.caption("Demo mode: no ADMIN_PASSWORD set, all users are admin.")
        return
    if st.session_state.get("is_admin"):
        st.sidebar.success("Admin logged in")
        if st.sidebar.button("Log out"):
            st.session_state["is_admin"] = False
            st.rerun()
        return
    pwd = st.sidebar.text_input("Admin password", type="password")
    if st.sidebar.button("Log in"):
        if hmac.compare_digest(pwd.encode(), _password().encode()):
            st.session_state["is_admin"] = True
            st.rerun()
        else:
            st.sidebar.error("Wrong password")
