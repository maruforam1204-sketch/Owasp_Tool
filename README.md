Follow this guide whenever you want to run your project. You need two terminals: Terminal 1 runs the practice website, and Terminal 2 runs the OWASP scanner dashboard.

Your project location:

C:\Download\python-security-tools

Your Python environment is .venv, and your actual Python project is inside the python-security-tools subfolder.
1. Open your project
1. Open VS Code.
2. Open your project folder.
3. Click Terminal → New Terminal.
2. Terminal 1 – Start the practice website
Run these commands one by one.

Command 1 – Go to the main folder
cd C:\Download\python-security-tools


Command 2 – Activate Python environment
.\.venv\Scripts\Activate.ps1


If PowerShell blocks activation, first run:
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force


Then activate again.

Command 3 – Go to the Python project folder
cd .\python-security-tools


Command 4 – Start the practice website
python practice_target.py


Expected result

Practice target running at
http://127.0.0.1:8000

Press Ctrl+C to stop.


Terminal 1 running

Do not close this terminal.
3. Terminal 2 – Start the OWASP dashboard
In VS Code, click Terminal → New Terminal again.

Run these commands one by one.

Command 1 – Go to the main folder
cd C:\Download\python-security-tools


Command 2 – Activate Python environment
.\.venv\Scripts\Activate.ps1


If necessary, use the same PowerShell execution-policy command from Terminal 1.

Command 3 – Go to the Python project folder
cd .\python-security-tools


Command 4 – Start the scanner dashboard
python scanner_web.py


Expected result

Dashboard running at:
http://127.0.0.1:5000
Terminal 2 running

4. Open the OWASP dashboard
Open Chrome and visit:
OWASP Top 10 Scanner

127.0.0.1:5000

<img width="1919" height="958" alt="image" src="https://github.com/user-attachments/assets/4d973123-8fef-4507-bb52-b678be46522d" />
<img width="1919" height="912" alt="image" src="https://github.com/user-attachments/assets/c0fd8b26-efcf-4e76-bed9-90a1858e0ae3" />
<img width="1906" height="967" alt="image" src="https://github.com/user-attachments/assets/b24f0459-d696-4517-8614-0346102e819a" />


