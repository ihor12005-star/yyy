# Сканер конфиденциальных данных (GUI Desktop Application)

## Overview
This project is a GUI desktop application built with Python and CustomTkinter, designed to analyze text data for sensitive information. Its primary purpose is to provide a robust and user-friendly tool for identifying various types of confidential data, including email credentials, cryptocurrency details, seed phrases, and access tokens, within diverse file formats. The application emphasizes real-time processing, multi-threading for a responsive UI, and secure local data handling, making it a powerful utility for data security analysis.

## User Preferences
I prefer simple language and clear explanations. I want iterative development, with frequent updates and opportunities for feedback. Ask before making major architectural changes or introducing new external dependencies. I value a clean and readable codebase. Do not make changes to files outside the explicitly mentioned scope (e.g., `app.py`, `index.html` are deprecated).

## System Architecture

### UI/UX Decisions
The application features a three-column layout for intuitive navigation and interaction:
- **Left Panel:** Checkboxes for selecting data types to scan.
- **Middle Panel:** Parsing settings, keyword input, text area for direct input, and control buttons (Start, Stop, Load File/Folder).
- **Right Panel:** Real-time terminal for logs and a tabbed results display (All Results, By Accounts).
A modern dark theme is implemented using CustomTkinter, providing a visually appealing and comfortable user experience. The design is adaptive, allowing panels to resize, and employs scrollable areas for large data displays.

### Technical Implementations
- **Core Technology:** Python 3.11 with CustomTkinter 5.2.1 for the GUI.
- **Multi-threading:** Parsing operations run in a separate daemon thread to ensure a non-blocking and responsive UI.
- **Real-time Logging:** Logs are displayed directly in the GUI terminal with color-coded messages (info, success, warning, error) and automatic scrolling.
- **Robust Stop Functionality:** A global flag (`stop_requested`) allows the parsing process to be gracefully halted at any point, ensuring proper resource release and UI restoration.
- **Data Type Detection:**
    - **Email Data:** Email addresses, Email:Password combinations.
    - **Cryptocurrency Data:** BTC, ETH/BSC, TRX, SOL addresses, and private keys (BTC WIF, ETH/HEX) with automatic conversion to various formats (HEX, HEX with 0x prefix, WIF Mainnet, WIF Compressed, WIF Testnet).
    - **Seed Phrases:** 12 and 24-word phrases.
    - **Gift Cards:** STEAM, AMAZON, XBOX.
    - **Access Tokens:** JWT, Discord.
    - **Miscellaneous:** IP addresses, phone numbers, credit card numbers.
- **File and Folder Handling:** Supports loading individual files (.eml, .json, .txt, .log) and ZIP archives containing nested folders and files. Automatic text extraction from .eml files.
- **Results Management:**
    - **All Results:** Comprehensive statistics and a list of findings (limited to 200).
    - **By Accounts:** Data grouped by email accounts (limited to 50 items per account).
- **Export Functionality:** Results can be exported in TXT, CSV, and JSON formats.

### Feature Specifications
- **Keyword Filtering:** Optional keyword input to focus scanning on specific terms.
- **Select/Deselect All:** Convenient buttons for managing data type selection.
- **Performance Optimizations:** Asynchronous file processing, progress updates, and result display limitations ensure efficient handling of large datasets without UI slowdowns.
- **Security:** All file processing is local, with no data transmitted to external servers. Robust error handling is implemented.

### System Design Choices
The application is designed as a standalone desktop utility, leveraging CustomTkinter for a native look and feel. The architecture prioritizes user experience through responsiveness, clear feedback (real-time logs), and comprehensive data handling capabilities. The class structure (`ScannerApp`) encapsulates UI creation, logging, scanning logic, file processing, and result management.

## External Dependencies
- `customtkinter==5.2.1`: GUI framework.
- `cryptography==41.0.7`: For cryptographic operations.
- `base58==2.1.1`: For Base58 encoding (e.g., Bitcoin addresses).
- `ecdsa==0.18.0`: For Elliptic Curve Digital Signature Algorithm operations.
- `Pillow==10.1.0`: For image processing (often a dependency for GUI elements).
- `packaging==23.2`: For version parsing and compatibility checks.