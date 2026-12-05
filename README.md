This repository contains Group A's (Gennadiy Ashurov, Karim Khalil, and Weijun Huang) Snort-based IDS project for CSC38000.

Functionality:
1. UI-based testing for individual packets to display functionality.
2. Live monitoring of packets with alarms (or not) visible in the UI.
3. Viewing and editing Snort rules directly from the UI.

How to run the code:
1. Install Snort 3 and create a Python virtual environment. Our implementation used `conda create -n Snort-IDS python=3.12`.
2. Activate the environment and run `pip install -r requirements.txt`.
3. Run the UI and test suite by typing `streamlit run app.py` while inside the app root directory.
4. In a separate terminal with the same environment activated, run `./start-snort` in the root directory to enable live passive monitoring.
Note: Click Refresh on the Alerts page to see new alerts appear in the logs.
