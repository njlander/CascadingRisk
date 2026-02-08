# LLM Prompt
I am working on a software tool to map how risk cascades through a system. The system is described in a number of .md files written in Obsidian. To make life easier, I also wrote a plugin for obsidian that takes the .md files and creates a .json output file which my python script then picks up and analyses to produce an html output. 
I am working with someone else to develop things further but he needs to get set up on his machine. He has installed python, and apparently nodejs, but basic commands like npm aren't recognised. 
Provide step-by-step instructions for:
1. How to set up a virtual environment (venv) in VS Code to avoid global corruption of python, etc
2. How to check javascript is properly installed so main.ts can be compiled
3. How to install the required python dependencies on the attached code, i.e., provide the exact commands to type in VS Code terminal to install them. Provide powershell and bash versions
4. Provide a short (max 200 words) explanation on why to use venv

# LLM Response
# Setup Instructions for Risk Engine Project

## 1. Setting Up Virtual Environment in VS Code

**PowerShell:**
Navigate to project directory 
`cd path\to\project` 
Create virtual environment 
`python -m venv venv` 
Activate virtual environment 
`.\venv\Scripts\Activate.ps1` 
If you get execution policy error, run: 
`Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`

**Or on Bash/Terminal:**
Navigate to project directory 
`cd path/to/project` 
Create virtual environment 
`python -m venv venv_NAME` 
Activate virtual environment 
`source venv/bin/activate`

**In VS Code:** Press `Ctrl+Shift+P`, type "Python: Select Interpreter", choose the venv interpreter (`./venv/Scripts/python.exe` or `./venv/bin/python`).

## 2. Checking JavaScript/Node.js Installation

**PowerShell/Bash:**
Check Node.js installation 
`node --version` 
Check npm installation 
`npm --version` 
If npm not recognized, reinstall Node.js from nodejs.org 
Restart terminal/VS Code after installation

**To compile TypeScript:**
Navigate to the plugin directory (NOT the src folder)
`cd obsidian-sample-plugin`
Install dependencies
`npm install
Compile main.ts  and watch for changes
`npm run dev`

**What `npm run dev` does:**
- Compiles `main.ts` → `main.js`
- Watches for file changes and auto-recompiles
- Keeps running until you press `Ctrl+C`

### Troubleshooting npm Not Recognized
If `npm` commands fail after installing Node.js:
**PowerShell:**
Check if Node.js is in PATH  
`$env:Path -split ';' | Select-String node`  
Restart VS Code completely (close all windows)  
Or restart terminal session  

**Bash:**
Check if Node.js is in PATH  
`echo $PATH | grep node`  
Reload shell configuration  
`source ~/.bashrc`  # or ~/.zshrc for zsh  

If still not working, reinstall Node.js and **check "Add to PATH"** during installation.
## 3. Installing Python Dependencies
Based on the code, here are the required Python dependencies:
**PowerShell/Bash:**
With venv activated  
`pip install pgmpy networkx`  

### Quick Verification Commands
**After installing dependencies:**
Verify installations 
`python -c "import pgmpy; print('pgmpy:', pgmpy.__version__)"` 
`python -c "import networkx; print('networkx:', networkx.__version__)"`

**To save dependencies for your colleague:**
**bash**
`pip freeze > requirements.txt`  

**Your colleague can then install everything with:**
**bash**
`pip install -r requirements.txt`
## 4. Why Use Virtual Environments (venv)
Virtual environments isolate project dependencies from your system-wide Python installation. This prevents version conflicts between projects—one project might need `pgmpy==0.1.19` while another needs `0.1.23`. Without venv, upgrading for one project breaks the other. Venv also keeps your global Python clean, makes dependency management reproducible (via `requirements.txt`), and allows safe experimentation without risking system stability. It's essential for professional development and collaboration, ensuring everyone works with identical package versions.


# Compiling main.ts
Once javascript is working properly, instructions to compile main.ts should be:
	`cd obsidian-sample-plugin` (NOT the src folder. sorry)
	`npm install`
	`npm run dev`
	This should produce `main.js` inn the plugin directory
See also: https://docs.obsidian.md/Plugins/Getting+started/Build+a+plugin but the above should sort you out considering I've written the .ts file, (Step 3 on this link tells you how to enable the plugin in Obsidian)


## VENV
to create a new one, in powershell:
**Navigate to your project folder** 
cd C:\path\to\your\project 
**Create venv using x64 Python** (I have x64 and ARM versions of Python installed, hence all the -x64 stuff in the following which you won't need to specify)
C:\Users\njlan\AppData\Local\Programs\Python\Python311-x64\python.exe -m venv venv-x64 (or venv_NAME)
**Activate it** 
.\venv-x64\Scripts\Activate.ps1  
**Upgrade pip** 
python -m pip install --upgrade pip 
**Install your dependencies** 
pip install pgmpy torch pandas numpy scipy scikit-learn joblib tqdm opt-einsum pyro-ppl

**Connect to the new venv**
VS Code: CTRL+SHIFT+P (opens command palette at the top)
python: select interpretor
choose .\venv-x64\Scripts\python.exe from the list
If it's not listed, click **"Enter interpreter path..."** → **"Find..."** → navigate to `venv-x64\Scripts\python.exe`



