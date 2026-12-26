# BroCyclone ControlView — GitHub Pages Testing Edition

A fully client-side administration dashboard demo. Built with vanilla HTML, CSS and JavaScript. No database, API, server, Netlify or third-party authentication is required.

## Demo features
- Complete responsive cyber-style dashboard UI
- One-click demo session (no real authentication)
- Overview cards and illustrative activity chart
- User directory: create, edit, delete and change status
- Administrator directory: create, edit, activate and suspend
- Device directory: register and toggle access status
- Notifications: create and delete demo announcements
- Activity log timeline
- Maintenance and preference toggles
- Dark/light theme
- JSON export and import
- Browser localStorage persistence

## Demo mode and data
All records are sample data stored in the browser's localStorage. Data is local to the current browser and device. Clearing site data or using a different browser/device will not share the records. The demo login is not real authentication and this project must not be used to protect real accounts or sensitive information.

## Deploy with GitHub Pages
1. Open the repository **Settings → Pages**.
2. Under **Build and deployment**, choose **Deploy from a branch**.
3. Select branch `main` and folder `/ (root)`, then save.
4. Wait for the Pages deployment workflow to complete.
5. Open the URL shown in the Pages settings.

A GitHub Actions workflow is included to publish the root directory on pushes to `main`.

## Local preview
Open `index.html` in a browser, or serve the repository root with any static web server.

## Project structure
```
.
├── .github/workflows/pages.yml
├── assets/
│   ├── css/styles.css
│   └── js/app.js
├── index.html
├── .nojekyll
└── README.md
```

## Security and limitations
This is intentionally a static testing prototype. User/admin records and settings are editable by anyone using the demo in their own browser. There is no server-side access control, real authentication, cross-device sync, push delivery, or database. Do not enter real passwords, personal data, or production credentials.
