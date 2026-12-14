## Setting Up the Malware Analysis Environment: REMnux, SIFT Workstation & INetSim ##





# # DOWNLOAD problems 



sudo find / -name "*.zip" -exec cp {} /home/remnux/Downloads/ \; 2>/dev/null


sudo chown -R remnux:remnux /home/remnux/Downloads

ls -lh /home/remnux/Downloads

sudo snap connect firefox:home


# System Update and Browser Installation


sudo apt update

sudo apt upgrade -y

sudo apt install firefox -y


# Create Workspace and Download Malware


mkdir -p ~/malware && cd ~/malware


** Open Firefox,--MalwareBazaar ---download malware, copy it to malware folder and extract it ---password infected—rename the malware to malware.exe **


# Run 

sha256sum malware.exe

md5sum malware.exe

file malware.exe

strings malware.exe | head -n 30

strings -el malware.exe | head -n 30

peframe malware.exe

die malware.exe

floss malware.exe | less

#or

floss --only static -- malware.exe | head -n 30

#then press q

capa malware.exe


# or

binwalk --run-as=root -e malware.exe

ls -lh _malware.exe.extracted/

capa _malware.exe.extracted/*.dll


# YARA Rule

nano rules.yar

rule SimpleTestRule

{
    meta:
        author = "Lopa Chowdhury"
        description = "Simple test rule to detect Windows PE headers"
    strings:
        $mz = "MZ"
    condition:
        $mz at 0
}

cat rules.yar

ls -l rules.yar

yara rules.yar malware.exe


sudo inetsim


# Key Findings from the New Sample (To Present to Your Instructo

•  1. File Identity (sha256sum, md5sum, file):

•	SHA-256: e80b644f744b53cf3ba9f0aa0370a6a2f39f9458c2424ef71d1200f5040b085f

•	MD5: 7a06e19ddfd4861bcadb538561cd7a9a

•	Type: 64-bit Windows GUI executable (PE32+, 9 sections, 9.53 MiB).

•  2. Structure & Metadata (die, peframe, floss):

•	.NET single-file binary compiled with Microsoft Visual C/C++ (Visual Studio 2022), bundling a signed 64-bit PE DLL resource.

•	Uses spoofed metadata (UkrainianQueens.dll) and contains 130,646 ASCII strings (including .NET runtime libraries and KERNEL32.DLL).

•  3. Anti-Analysis & Suspicious APIs (peframe):

•	Anti-Debug: IsDebuggerPresent, OutputDebugStringA/W, and RaiseException to detect debugging/analysis environments.

•	System Activity: Process injection (migrate apc), privilege escalation (escalate priv), Windows registry modification (win registry), and MD5/SHA1/CRC32 constants.

•  4. Inner Payload Capabilities (dd + capa payload.dll):

•	Extracted the embedded payload.dll (1.3 MiB, SHA-256: ad68488b04db1d0a1016da1a9ba55313cf063c083b63a824426402cd22971df6).

•	MITRE ATT&CK: Obfuscation via XOR encoding & RC4 encryption (T1027), System Information Discovery (T1082), and runtime API resolution (T1129), alongside HTTP communication and file read/write capabilities.

•  5. Detection & Containment (yara, inetsim):

•	YARA: Detected the Windows "MZ" PE header with custom rule SimpleTestRule (SimpleTestRule malware.exe).

•	Network Simulation: Isolated network activity by running fake HTTP (80), HTTPS (443), FTP (21), and SMTP (25) services on 127.0.0.1 via INetSim


This is a 64-bit Windows .NET malware that hides itself using anti-debugging and XOR/RC4 encryption to steal system information and files over HTTP, which we successfully detected with a custom YARA rule and safely isolated using INetSim.















##  Sl. No. 3: Forensic Acquisition: FTK Imager, Creating Forensic Images & Hash Verification  ##


## Part 1: Windows-e FTK Imager (Jodi Ekhono Baki Thake)

Windows PC-browser open Google-e Exterro FTK Imager free download

1.	Installed FTK Imager open koro → File → Create Disk Image click koro.

3.	Physical Drive (choto pen drive thakle) ba Contents of a Folder (Desktop-e ekta choto folder baniye) select koro → Next → drive/folder select kore Finish.
   
5.	Add → E01 → Next → Case/Evidence number-e 001 likhe Next → save location (Desktop) o filename (test_image) diye Finish → Start click koro.

7.	Kaj shesh hole Verify Drive/Image click kore MD5 ar SHA1 hash-er pashe Verify result: Match lekha-tar ekta screenshot tule nao.
   

##  REMnux VM-e Autopsy Install


##  Method 2: Shortcut Method

apt update && apt install -y snapd

systemctl enable --now snapd.socket

snap install autopsy

snap connect autopsy:home

snap connect autopsy:removable-media

cp /root/forensics/nps-2009-canon2-gen6.E01 /home/remnux/

autopsy –nosplash

## 1. Open Autopsy & Create a New Case

•	REMnux Terminal → type autopsy (or autopsy --nosplash) → press Enter.

•	Welcome Window → click New Case.

•	Case Name → type Lab02 → click Next → click Finish.


## 1. Finish Creating the Case

•	Click Next > at the bottom of this window.

•	On the Optional Information screen, leave the boxes blank (or enter 002 for Case Number) and click Finish.

# 2. Load the Forensic Disk Image (.E01)

 # nps-2009-canon2-gen6.E01Download it from digital corpora and paste it root folder
 
##Add Data Source window → click Next.

•	Select Type of Data Source → click Disk Image or VM File → click Next.

•	Path → click Browse → open /root/forensics/ (or /home/remnux/ if using Snap) → select nps-2009-canon2-gen6.E01 → click Open → click Next

##Important Snap Tip: Because your Autopsy is running from Snap, if /root/forensics/ does not show up in the Browse window, run this one command in your terminal to place the file directly into your Autopsy Desktop folder, then select it from Desktop in Browse:)


cp /root/forensics/nps-2009-canon2-gen6.E01 /root/snap/autopsy/common/Desktop/

.# Start the Scan

•	Configure Ingest Modules → keep default checkboxes selected → click Next → click Finish.

•	Bottom-right corner → wait 10–20 seconds until the loading bar reaches 100%.


# Terminal-e niche dewa duto command copy-paste kore Enter dao:

Bash

sudo cp -r /root/snap/autopsy/common/Desktop/Lab02/Reports /home/remnux/Desktop/

sudo chown -R remnux:remnux /home/remnux/Desktop/Reports

##Root pass—malware

## complete



##1. Hash Verification (Verify result: Match) — Windows FTK Imager-e

•	Kothay click korbe: FTK Imager open kore File → Add Evidence Item → Image File select kore nps-2009-canon2-gen6.E01 load koro → Bam pasher panel-e image-tar upor Right-Click → Verify Drive/Image dao.

•	Ki dekhabe: Screen-e MD5 ar SHA1 Hash-er pashe Verify result: Match lekha-ta sir-ke dekhao ebong ekta Screenshot nao.

##2. Partition o File System (vol2 / DOS FAT16) — Autopsy-te

•	Kothay click korbe: Autopsy-r bam pashe Directory Tree-te Data Sources → nps-2009-canon2-gen6.E01 expand koro.

•	Ki dekhabe: Bam pashe vol2 (DOS FAT16) ebong top-right table-e Size (Bytes): 31129600 o Sector Size: 512 dekhao.

##3. Active Files (100CANON-er 38-ta Chobi) — Autopsy-te

•	Kothay click korbe: Bam pashe vol2 → DCIM (4) → 100CANON (38)-e click koro → Top-right table theke jekono ekta .JPG chobi-te click koro → Niche Data Content panel-e Application tab-e click koro.

•	Ki dekhabe: Bam pashe folder tree, upore 38-ta file-er list, ar niche chobi-tar preview dekhiye ekta Screenshot nao.

##4. Deleted Files Recovery — Autopsy-te

•	Kothay click korbe: Bam pasher Directory Tree-te niche File Views → Deleted Files-e click koro → Top-right table theke lal X icon dewa jekono file-e click koro.

•	Ki dekhabe: Delete hoye jawa file-er list ebong niche tar recovered preview/data dekhiye ekta Screenshot nao.

##5. Camera Metadata & Timestamps (EXIF Info) — Autopsy-te

•	Kothay click korbe: Jekono ekta .JPG chobi select kora obosthay niche Data Content panel-e File Metadata tab-e click koro (camera model dekhte chaile bam pashe Data Artifacts → EXIF Metadata-teo click korte paro).

•	Ki dekhabe: Niche table-e chobi tolar Date/Time (Timestamps), MD5 Hash, ebong Camera Model (Canon) sir-ke dekhao.

##6. Final HTML Report — Autopsy-te

•	Kothay click korbe: Bam pashe ekdom niche Reports-e click koro → Generate Report → HTML Report select kore Next → Finish dao → Pop-up link (ba bam pashe Reports → HTML Report)-e double-click koro.

•	Ki dekhabe: Browser-e report open hole tar ekta Screenshot nao.
































## ** Assignment 2: Digital Evidence Collection, Chain of Custody, Basic Autopsy Investigation ** ##


# Method 2: Shortcut Method

apt update && apt install -y snapd

systemctl enable --now snapd.socket

snap install autopsy

snap connect autopsy:home

snap connect autopsy:removable-media

cp /root/forensics/nps-2009-canon2-gen6.E01 /home/remnux/

autopsy –nosplash

## Download Both Split Image Files

•  Download Files: Download both nps-2008-jean.E01 and nps-2008-jean.E02 from Digital Corpora.

•  Same Folder: Save both files inside the exact same folder (e.g., Desktop\Assignment2_Jean).

•  Load Rule: Always select only nps-2008-jean.E01 in FTK Imager or Autopsy (.E02 loads automatically).

# 1. Autopsy-te nps-2008-jean.E01 Load Kora

•	Copy Files: nps-2008-jean.E01 ebong nps-2008-jean.E02 dutoi REMnux-er 
/root/snap/autopsy/common/Desktop/ folder-e rakho.

•	Create Case: Terminal-e sudo autopsy --nosplash (password: malware) run kore New Case (Assignment02) → Add Data Source → Disk Image or VM File → nps-2008-jean.E01 select koro.

•	Run Email Parser: Configure Ingest Modules-e অবশ্যই Email Parser tick rekhe Next → Finish 
2. Spreadsheet Metadata Check (Screenshot 2)

•	Open Jean's Folder: Bam pasher Directory Tree-te expand koro: Data Sources → nps-2008-jean.E01 → Documents and Settings → Jean → Desktop (ba My Documents).

•	Verify Author: Leaked spreadsheet file-tate (m57biz.xls) click kore niche File Metadata tab open koro → author "Alison" (2 months earlier) dekhiye Screenshot 2 nao.

# ৪-ta step follow koro:

•	1. Email Messages Open Koro:

o	Bam pasher Directory Tree-te Data Artifacts → Email Messages expand kore Inbox-e click koro.

o	(Othoba uporer toolbar-e Communications button-e click kore jean@m57.biz select korleo shob email ekshathe ashbe।)

•	2. Phishing Email Select Koro:

o	Top-right table theke jean@m57.biz-e asha urgent "background check" subject-er email-tate click koro.

•	3. Headers Tab Check Koro (Screenshot):

o	Niche Data Content panel-e Headers tab-e click koro ebong ei ৩-ta evidence dekhiye Screenshot nao:

	From: Spoofed @m57.biz address

	Return-Path: tuckgorge@hotmail.com / tuckgorge@gmail.com

	Received: from xy.dreamhostps ebong IP 208.97.132.81

•	4. Sent Items & Warning Email Dekho:

o	Sent Items-e click kore Jean je confidential spreadsheet-ta attacker-ke pathiyechilo sheta dekho, ar Inbox-e real Alison-er warning email-ta check koro

4. Final HTML Report Generate (Screenshot 4)
5. 
•	Bam pashe ekdom niche Reports → Generate Report → HTML Report → Next → Finish click koro → browser-e report open hole Screenshot 4 nao.




























## Assignment-5 (Static Malware Analysis: PEiD, PEStudio & Bintext String Extraction)

##  Open Firefox & Download a Sample  ##

•	Type firefox & and press Enter to open the browser.

•	Go to bazaar.abuse.ch (MalwareBazaar) → click MalwareBazaar Database → search tag:exe and download any small Windows .exe sample (under 1–2 MB works fastest). 

3. Extract the .zip File
4. 

Run

cd malware

ls

sha256sum malware2.exe

#paste that SHA-256 hash into virustotal.com and take Screenshot 1 showing the malware detection results.

#Switch to Host-Only

## VM win 10 ##

##2.Disable Windows Defender Temporarily:2 min.

Inside your isolated Windows 10 VM, click the Start menu, search for Windows Security, and open Virus & threat protection → Manage settings. Turn Real-time protection to Off s

•  Transfer malware2.exe to Windows 10 VM

•	Move malware2.exe into a folder on your isolated Windows 10 VM (for example, Desktop\Lab5\malware2.exe).


•	##Transfer malware2.exe to Windows 10 VM

•	https://bazaar.abuse.ch/download/ce9e0fe2936ce20a274eb7b4dcd3f94cbd2fc68f60907d6b2fe1d4d5e2f329b6/

•	
•	download—extracts—change name malware2


Download •  PEiD, •  PEStudio, Bintext

#Switch to Host-Only



•  PEiD (Windows 10 VM — Screenshot 2)

•	Open PEiD.exe → click ... → select malware2.exe → check the bottom box for the packer or compiler name → take Screenshot 2.

•  PEStudio (Windows 10 VM — Screenshot 3)

•	Open pestudio.exe → click File → Open → select malware2.exe.

•	View the MD5, SHA1, SHA256 hashes, file size, entropy, file signature, target CPU/subsystem, and compiler timestamp → take Screenshot 3.

•  Bintext (Windows 10 VM — Screenshot 4)

•	Open Bintext.exe → click Browse → select malware2.exe → click Go to display the extracted ASCII and Unicode strings → take Screenshot 4.

#complete

























## Assignment-8(a): Memory Forensics in REMnux using Volatility 3

## 1.Open the REMnux Terminal: ##

Boot into your REMnux VM and press Ctrl + Alt + T (or click the black >_ terminal icon on the bottom bar).

Verification: A terminal prompt (remnux@remnux:~$) opens on your screen.

## 2.Check Volatility 3 & Prepare Your Downloads Folder: ##

Verify that Volatility 3 (vol) is already installed in REMnux and switch to your ~/Downloads folder:

Bash

cd ~/Downloads

vol -h | head -n 20

(Note: If vol says command not found, run the manual setup from your notebook: 
git clone https://github.com/volatilityfoundation/volatility3.git

cd volatility3

python3 -m venv venv && . venv/bin/activate

pip install -e ".[dev]"

1. Download & Extract the Memory Dump
2. 
Open Firefox (firefox &), go to digitalcorpora.org, search pat-2009-12-10, open the M57-Patents page,

In Firefox, click that blue link at the top: 

[https://downloads.digitalcorpora.org/corpora/scenarios/2009-m57-patents/]

(https://downloads.digitalcorpora.org/corpora/scenarios/2009-m57-patents/)

Click the ram/ folder.

 and download pat-2009-12-10.mddramimage.zip
 
## THEN ##

cd ~/Downloads/volatility3

source venv/bin/activate


## 1. Move & Unzip the Downloaded File ##

Bash

mv ~/snap/firefox/common/Downloads/pat-2009-12-10* ~/Downloads/ 2>/dev/null

cd ~/Downloads

unzip -o pat-2009-12-10*.zip

ls -lh

## 2. Activate (venv) & Run All Assignment ##

cd ~/Downloads/volatility3

source venv/bin/activate

## 1. Volatility 3 Help Banner (Screenshot 1): ##

Bash

python3 vol.py -h | head -n 25

python3 vol.py -f /home/remnux/Downloads/pat-2009-12-10.mddramimage windows.info

python3 vol.py -f /home/remnux/Downloads/pat-2009-12-10.mddramimage windows.pslist

## 3. Scan for Suspicious DLLs & Memory Injections (Screenshot 4) ##

python3 vol.py -f /home/remnux/Downloads/pat-2009-12-10.mddramimage windows.dlllist | grep -i "avgrsstx.dll"

python3 vol.py -f /home/remnux/Downloads/pat-2009-12-10.mddramimage windows.malfind | head -n 45


## 1. Capture windows.info (OS & Kernel Info — Screenshot 2) ##

##Identify OS & Kernel Details:

python3 vol.py -f /home/remnux/Downloads/pat-2009-12-10.mddramimage windows.info

##List Active Processes:

python3 vol.py -f /home/remnux/Downloads/pat-2009-12-10.mddramimage windows.pslist

##Scan for Suspicious DLLs & Injected Memory Regions:



python3 vol.py -f /home/remnux/Downloads/pat-2009-12-10.mddramimage windows.dlllist | grep -i "avgrsstx.dll"
















## Assignment8(b): Network Forensics with Wireshark

mkdir -p ~/netforensics && cd ~/netforensics


1. Clean Up the Empty File & Fetch the Exact .pcap.zip Link
   
## Run these commands in your ~/netforensics terminal: ##

Bash

cd ~/netforensics

rm -f 2023-03-02-IcedID-infection-traffic.pcap.zip

curl -s https://www.malware-traffic-analysis.net/2023/03/02/index.html | grep -oE '2023-03-02[^"]*\.pcap\.zip' | head -n 1


## 1. Download & Extract the PCAP File ##

cd ~/netforensics

wget https://www.malware-traffic-analysis.net/2023/03/02/2023-03-02-RigEK-to-malware-loader-to-Redline-Stealer.pcap.zip
7z x 2023-03-02-RigEK-to-malware-loader-to-Redline-Stealer.pcap.zip -pinfected_20230302
ls -lh


## 2. Run tcpdump Packet Filtering Commands Screenshot 1 ##

tcpdump -nn -r *.pcap -c 15

tcpdump -r *.pcap port 80 | wc -l

tcpdump -nn -r *.pcap port 80 and host 10.3.2.101 | grep -E "GET|POST"

## 3. Export the Dropped ##

mkdir -p ~/netforensics/evidence

wireshark *.pcap &

1.	In Wireshark, type http in the top display filter bar and press Enter to see the HTTP/1.1 traffic transferring the executable.
   
3.	Click File → Export Objects → HTTP... in the top menu.
   
5.	Click Save All, select /home/remnux/netforensics/evidence, and save the exported files (including putingods.exe).
   
•	Capture Screenshot 2 showing the Wireshark HTTP Object List with the .exe payload.


Bash

cd ~/netforensics/evidence

ls -lh


# 4. Static Malware Analysis #

Bash

cd ~/netforensics/evidence

ls -lh

sha256sum *.exe

md5sum *.exe

file *.exe

floss --only static -- *.exe | head -n 35

capa *.exe

##putingods.exe (SHA-256: 0795128a...) is a 32-bit Windows .NET executable containing 7,752 static strings. It evades analysis by detecting debuggers and VMs (QEMU), hides its payload via Base64/AES/MD5 encryption with reflective memory loading, and scans local files and directories.






