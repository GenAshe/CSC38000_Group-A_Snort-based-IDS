This repository contains Group A's (Gennadiy Ashurov, Karim Khalil, and Weijun Huang) Snort-based IDS project for CSC38000.

Prerequisites: Linux, Conda, and the build dependencies for Snort 3 and DAQ.

Functionality:

- Live network traffic displayed in the UI, with repeated packets grouped and counted.
- Snort alerts grouped by matching details, showing occurrence counts and the latest timestamp.
- Add, edit, enable, disable, and delete Snort rules through the UI.
- Click a packet in Live Traffic to create a rule from it.

How to run the code:

1) Clone the repository and enter its root directory.

2) Create the conda environment and install Python dependencies:

   ```bash
   conda create -n Snort-IDS python=3.12
   conda activate Snort-IDS
   python -m pip install -r requirements.txt
   ```

3) Download, patch, and build Snort 3.13.3.0, then grant capture permissions:

   ```bash
   python backend.py --build-snort
   sudo setcap cap_net_admin,cap_net_raw=eip .runtime/bin/snort
   ```

5) In the terminal, activate the environment with

   ```bash
   conda activate Snort-IDS
   ```

   and run the UI by typing

   ```bash
   streamlit run ui.py
   ```

6) In a separate terminal within the same directory, activate the environment with

   ```bash
   conda activate Snort-IDS
   ```

   and run

   ```bash
   python backend.py --interfaces enp13s0 lo wlp14s0
   ```

Note: The above interfaces are examples. Input only the interfaces you want snort-ids to monitor. To see your local interfaces, run

```bash
python backend.py --list-interfaces
```
