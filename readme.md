Buat virtual environment dan aktifkan
Linux / macOS:

python3 -m venv venv
source venv/bin/activate


Windows PowerShell:

python -m venv venv
venv\Scripts\Activate.ps1


Install dependency utama:

pip install -r requirements.txt


(Jika pakai fitur COA generator) — install reportlab:

pip install reportlab


(Opsional — DOM checks) Pasang Playwright + browser:

pip install playwright
playwright install chromium


(Opsional — OpenAI AI) set env var API key (jika ingin pakai --ai-model openai):
Linux / macOS:

export OPENAI_API_KEY="sk-..."


Windows (PowerShell):

setx OPENAI_API_KEY "sk-..."
# restart shell setelah setx

Command — contoh penggunaan (singkat)
1. Tampilkan help
python chimera.py --help

2. Scan dasar (GET)
python chimera.py -u "https://target.example/path?x=1" --agree-terms --coa-file ./coa.pdf --out report.json --html-out report.html

3. Scan form POST 
python chimera.py -u "http://target.example/search.php?test=query" --method POST -p searchFor --data "searchFor=test&goButton=go" --agree-terms --coa-file ./coa.pdf --payload-file payloads_small.txt --auto --out report.json --html-out report.html --threads 8 --timeout 20 --rate 2 --max-tests 300

4. Gunakan file payload khusus
python chimera.py -u "https://target.example/search?q=1" --agree-terms --coa-file ./coa.pdf --payload-file payloads_small.txt --out report.json --html-out report.html

5. Aktifkan DOM checks 
python chimera.py -u "https://target.example/path?x=1" --agree-terms --coa-file ./coa.pdf --dom --out report.json --html-out report.html

6. Gunakan AI (OpenAI) untuk saran payload (pastikan OPENAI_API_KEY sudah di-set)
python chimera.py -u "https://target.example/path?x=1" --agree-terms --coa-file ./coa.pdf --ai-model openai --openai-key-env OPENAI_API_KEY --out report.json --html-out report.html

7. Contoh cepat: jalankan sampling kecil 
python chimera.py -u "http://testphp.vulnweb.com/search.php?test=query" --method POST -p searchFor --data "searchFor=test&goButton=go" --agree-terms --coa-file .\coa.pdf --payload-file payloads_small.txt --auto --out report.json --html-out report.html --threads 8 --timeout 12 --rate 2 --max-tests 200

8. Generate COA cepat (jika belum punya)
python generate_coa.py --name "pain" --org "Nexora" --scope "Cyber Security PenTest" --days 120 --output coa.pdf


kalau sudah menjalankan lalu gunakan ini start .\report.html untuk melihat vulnnya

tools ini generate dari pain 

http://testphp.vulnweb.com/search.php?test=query# chimera-xss
