# AutoNetScan

A fast, multi-threaded Python network scanner that discovers active hosts and open ports within a CIDR range.  
It supports auto-detecting your local network, GUI or console prompts, and exports results to CSV.

**Author:** Dilshad — [GitHub](https://github.com/cool5102/Dilshad)  
**LinkedIn:** [linkedin.com/in/dilshad-tech](https://linkedin.com/in/dilshad-tech)

---

## 🚀 Features
- Scan single IPs or full CIDR ranges (e.g., `192.168.1.0/24`)
- Auto-detect your local IP and subnet
- Optional GUI popup (via `tkinter`)
- Multi-threaded for high-speed scanning
- Saves results as CSV in `results/`
- Works on both **Windows** and **Linux**

---

## ⚙️ Requirements
- Python 3.7+
- Optional: `tkinter` (for GUI popup)
- Works completely with Python’s standard library

---

## 🧩 Installation

### 🔹 Linux (Ubuntu/Debian)
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
sudo apt install -y python3-tk  # optional, for GUI popup

git clone https://github.com/cool5102/AutoNetScan.git
cd AutoNetScan
python3 -m venv venv
source venv/bin/activate
