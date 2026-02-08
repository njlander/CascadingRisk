### **Configuring Obsidian Plugin to Use venv Python**

Most Obsidian Python plugins (like **Templater** or custom scripts) let you specify the Python interpreter path. Here's how:

1. **Find your venv's Python path**
    
    powershell
    
    Copy
    
    C:\One Dpath\to\your\project\venv-x64\Scripts\python.exe  
    "C:\Users\njlan\OneDrive\Danu Consulting\03. Projects\PluginDev\venv-x64\Scripts\python.exe"
    
2. **In Obsidian:**
    
    - Go to **Settings → Community Plugins → [Your Python Plugin]**
    - Look for a setting like **"Python Path"** or **"Python Interpreter"**
    - Paste the full path: `C:\path\to\your\project\venv-x64\Scripts\python.exe`

## VENV
to create a new one, in powershell:
**Navigate to your project folder** 
cd C:\path\to\your\project 
**Create venv using x64 Python** 
C:\Users\njlan\AppData\Local\Programs\Python\Python311-x64\python.exe -m venv venv-x64 (or venv_NAME)
**Activate it** 
.\venv-x64\Scripts\Activate.ps1  
**Upgrade pip** 
python -m pip install --upgrade pip 
**Install your dependencies** 
pip install pgmpy torch pandas numpy scipy scikit-learn joblib tqdm opt-einsum pyro-ppl

**Connect to the new venv**
VS Code: CTRL+SHIFT+P
python: select interpretor
choose .\venv-x64\Scripts\python.exe from the list
If it's not listed, click **"Enter interpreter path..."** → **"Find..."** → navigate to `venv-x64\Scripts\python.exe`

**Check it**
Powershell
python --version
where python

should show python 3.11.9 and point to venv-x64\Scripts\python.exe
python -m venv venv_NAME
