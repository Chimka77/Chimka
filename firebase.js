import { initializeApp } from "https://www.gstatic.com/firebasejs/11.6.0/firebase-app.js";
import { getAnalytics } from "https://www.gstatic.com/firebasejs/11.6.0/firebase-analytics.js";
import {
  initializeAppCheck,
  ReCaptchaEnterpriseProvider,
} from "https://www.gstatic.com/firebasejs/11.6.0/firebase-app-check.js";

const firebaseConfig = {
  apiKey: "AIzaSyDiDHuxkF_AhaCW6ysResIEGeL6Lh1DZoM",
  authDomain: "project-ca744cbc-6396-44f9-aba.firebaseapp.com",
  projectId: "project-ca744cbc-6396-44f9-aba",
  storageBucket: "project-ca744cbc-6396-44f9-aba.firebasestorage.app",
  messagingSenderId: "143940518078",
  appId: "1:143940518078:web:2b893f65ed79dc6f095eef",
  measurementId: "G-4QGWRD3767",
};

export const app = initializeApp(firebaseConfig);
export const analytics = getAnalytics(app);

export const appCheck = initializeAppCheck(app, {
  provider: new ReCaptchaEnterpriseProvider("6LeRW1IuAAAAAGoqQUMsy2zMUA2E_2IbJcTHgziC"),
  isTokenAutoRefreshEnabled: true,
});
