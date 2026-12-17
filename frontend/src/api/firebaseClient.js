import { getApp, getApps, initializeApp } from 'firebase/app';
import {
  GoogleAuthProvider,
  createUserWithEmailAndPassword,
  getAuth,
  signInWithCustomToken,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
} from 'firebase/auth';
import { doc, getFirestore, onSnapshot } from 'firebase/firestore';
import { apiRequest } from './client';

let cachedInit = null;

function envFallbackConfig() {
  const projectId = import.meta.env.VITE_FIREBASE_PROJECT_ID || '';
  const apiKey = import.meta.env.VITE_FIREBASE_API_KEY || '';
  const appId = import.meta.env.VITE_FIREBASE_APP_ID || '';
  if (!projectId || !apiKey || !appId) return null;
  return {
    configured: true,
    projectId,
    apiKey,
    authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN || `${projectId}.firebaseapp.com`,
    storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET || `${projectId}.firebasestorage.app`,
    messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID || '',
    appId,
  };
}

export async function initFirebaseWeb() {
  if (cachedInit) return cachedInit;
  let cfg = envFallbackConfig();
  if (!cfg) {
    try {
      cfg = await apiRequest('/api/firebase/web-config');
    } catch {
      cfg = { configured: false };
    }
  }
  if (!cfg?.configured || !cfg.apiKey || !cfg.projectId || !cfg.appId) {
    return { configured: false, auth: null, db: null, projectId: cfg?.projectId || '' };
  }

  const firebaseConfig = {
    apiKey: cfg.apiKey,
    authDomain: cfg.authDomain || `${cfg.projectId}.firebaseapp.com`,
    ...(cfg.databaseURL ? { databaseURL: cfg.databaseURL } : {}),
    projectId: cfg.projectId,
    storageBucket: cfg.storageBucket || `${cfg.projectId}.firebasestorage.app`,
    messagingSenderId: cfg.messagingSenderId || '',
    appId: cfg.appId,
    ...(cfg.measurementId ? { measurementId: cfg.measurementId } : {}),
  };

  const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
  const auth = getAuth(app);
  const db = getFirestore(app);
  cachedInit = { configured: true, projectId: cfg.projectId, auth, db };
  return cachedInit;
}

export async function signInWithCustomSentinelToken(customToken) {
  if (!customToken) return false;
  const fb = await initFirebaseWeb();
  if (!fb.configured || !fb.auth) return false;
  await signInWithCustomToken(fb.auth, customToken);
  return true;
}

export async function signInWithFirebaseEmail(email, password) {
  const fb = await initFirebaseWeb();
  if (!fb.configured || !fb.auth) {
    throw new Error('Firebase Web App SDK config (API Key & App ID) is not yet configured.');
  }
  const cred = await signInWithEmailAndPassword(fb.auth, email, password);
  const idToken = await cred.user.getIdToken(true);
  return { user: cred.user, idToken };
}

export async function signUpWithFirebaseEmail(email, password) {
  const fb = await initFirebaseWeb();
  if (!fb.configured || !fb.auth) {
    throw new Error('Firebase Web App SDK config (API Key & App ID) is not yet configured.');
  }
  const cred = await createUserWithEmailAndPassword(fb.auth, email, password);
  const idToken = await cred.user.getIdToken(true);
  return { user: cred.user, idToken };
}

export async function signInWithFirebaseGoogle() {
  const fb = await initFirebaseWeb();
  if (!fb.configured || !fb.auth) {
    throw new Error('Firebase Web App SDK config (API Key & App ID) is not yet configured.');
  }
  const provider = new GoogleAuthProvider();
  const cred = await signInWithPopup(fb.auth, provider);
  const idToken = await cred.user.getIdToken(true);
  return { user: cred.user, idToken };
}

export async function signOutFirebase() {
  try {
    const fb = await initFirebaseWeb();
    if (fb.configured && fb.auth) {
      await signOut(fb.auth);
    }
  } catch {
    // ignore sign-out error
  }
}

export async function subscribeOrgRealtime(orgId, { onMetrics, onError } = {}) {
  if (!orgId) return () => {};
  const fb = await initFirebaseWeb();
  if (!fb.configured || !fb.db || !fb.auth?.currentUser) {
    return () => {};
  }
  const metricsRef = doc(fb.db, 'organizations', String(orgId), 'liveMetrics', 'current');
  const unsub = onSnapshot(
    metricsRef,
    (snap) => {
      if (snap.exists() && onMetrics) {
        onMetrics(snap.data());
      }
    },
    (err) => {
      if (onError) onError(err);
    },
  );
  return unsub;
}
