# CYBERSHIELD – Windows Installation & Execution Guide

This beginner-friendly guide walks you through setting up and running **CyberShield** on **Windows 10/11** using **Visual Studio Code**, **CMake**, **vcpkg**, and **PostgreSQL**.

---

## 1. Prerequisites Checklist

| Component | Minimum Version | Installation Source |
|---|---|---|
| **C++ Compiler** | MSVC v143 (VS 2022) or GCC 9+ | Visual Studio 2022 Community with "Desktop development with C++" |
| **CMake** | 3.15+ | Included with Visual Studio or [cmake.org](https://cmake.org/download/) |
| **vcpkg** | Latest | [github.com/microsoft/vcpkg](https://github.com/microsoft/vcpkg) |
| **PostgreSQL** | 12+ | [postgresql.org/download/windows/](https://www.postgresql.org/download/windows/) |
| **VS Code** | Latest | [code.visualstudio.com](https://code.visualstudio.com/) |

---

## 2. Step-by-Step Setup Instructions

### Step 1: Install Visual Studio 2022 with C++ Tools
1. Download **Visual Studio 2022 Community Edition** (Free).
2. During installation, select the workload:
   - **Desktop development with C++**
   - Ensure **MSVC C++ x64/x86 build tools** and **C++ CMake tools for Windows** are checked.

### Step 2: Install and Setup PostgreSQL
1. Download the Windows installer from `https://www.postgresql.org/download/windows/`.
2. Follow the setup wizard and set a password for the default `postgres` user (e.g. `postgres` or `admin123`).
3. Open **pgAdmin 4** or the **SQL Shell (psql)**.
4. Create the database:
   ```sql
   CREATE DATABASE cybershield_db;
   ```
5. Execute the schema and seed script:
   - In **pgAdmin 4**: Open `Tools -> Query Tool`, open `CyberShield/database/database.sql`, and click **Execute (F5)**.
   - Or in **psql**:
     ```bash
     psql -U postgres -d cybershield_db -f "d:\دكتور كمال\CyberShield\database\database.sql"
     ```

### Step 3: Install vcpkg (Package Manager)
If you don't already have `vcpkg` installed:
```powershell
# In PowerShell (Run as Administrator or User):
cd C:\
git clone https://github.com/microsoft/vcpkg.git
cd vcpkg
.\bootstrap-vcpkg.bat
.\vcpkg integrate install
```

### Step 4: Install C++ Dependencies via vcpkg
```powershell
vcpkg install cpp-httplib:x64-windows nlohmann-json:x64-windows openssl:x64-windows libpqxx:x64-windows
```

---

## 3. Building and Running the C++ Backend

### Method A: Build Using CMake & vcpkg (Recommended)
Open the "x64 Native Tools Command Prompt for VS 2022" or PowerShell in `CyberShield/backend`:
```powershell
cd "d:\دكتور كمال\CyberShield\backend"

# Configure with CMake using vcpkg toolchain
cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE="C:\vcpkg\scripts\buildsystems\vcpkg.cmake" -DVCPKG_TARGET_TRIPLET="x64-windows"

# Build the project
cmake --build build --config Release

# Run the server
.\build\Release\cybershield_server.exe
```

### Method B: Direct Compilation with MSVC (Fast Standalone)
Open the Visual Studio 2022 Developer Command Prompt and execute:
```powershell
cd "d:\دكتور كمال\CyberShield\backend"
cl /std:c++17 /EHsc /utf-8 /Fe:cybershield_server.exe main.cpp routes.cpp crypto.cpp database.cpp auth.cpp phishing.cpp password_analyzer.cpp vault.cpp ws2_32.lib crypt32.lib bcrypt.lib

# Run the server
.\cybershield_server.exe
```

### Running Unit & Verification Tests
To run the automated cryptographic and algorithmic test suite:
```powershell
cd "d:\دكتور كمال\CyberShield\backend"
.\cybershield_tests.exe
```
Output:
```
========================================================
  CYBERSHIELD BACKEND INTEGRATED VERIFICATION SUITE
========================================================
[TEST] Running Cryptography Suite...
  [PASS] SHA-256 hashing verified.
  [PASS] Password KDF & constant-time verification verified.
  [PASS] AES-256-GCM encryption and decryption round-trip verified.
  [PASS] Tamper detection and authentication integrity tag verified.
[TEST] Running Phishing Detection Suite...
  [PASS] Phishing analysis defensive heuristics verified.
[TEST] Running Password Analyzer Suite...
  [PASS] Password analyzer and generator verified.
[TEST] Running Vault & Auth Suite...
  [PASS] Vault cryptographic storage and authentication flow verified.

>>> ALL CYBERSHIELD BACKEND UNIT & INTEGRATION TESTS PASSED! <<<
```

---

## 4. Running the Frontend
The frontend is built using standard **HTML5, CSS3, and Vanilla JavaScript**.

You have two simple options to run it:
1. **Directly via the C++ Backend**:
   - Start `cybershield_server.exe`.
   - Open your browser and navigate to: `http://localhost:8080/index.html`.
2. **Via VS Code Live Server**:
   - In VS Code, open the folder `CyberShield/frontend`.
   - Right-click `index.html` and choose **"Open with Live Server"**.
