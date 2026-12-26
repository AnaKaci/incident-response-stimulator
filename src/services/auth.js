// Sign-in (Firebase Authentication) and saved progress (Cloud Firestore).
// Exposes window.SimAuth for script.js and fires a "simauth:change" event
// whenever the signed-in user changes.
import { initializeApp } from "https://www.gstatic.com/firebasejs/13.5.1/firebase-app.js";
import {
  getAuth,
  onAuthStateChanged,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  updateProfile,
  sendPasswordResetEmail,
  signOut as firebaseSignOut
} from "https://www.gstatic.com/firebasejs/13.5.1/firebase-auth.js";
import {
  getFirestore,
  doc,
  getDoc,
  setDoc,
  deleteDoc,
  getDocs,
  onSnapshot,
  collection,
  query,
  where,
  serverTimestamp
} from "https://www.gstatic.com/firebasejs/13.5.1/firebase-firestore.js";

const app = initializeApp(window.FIREBASE_CONFIG);
const auth = getAuth(app);
const db = getFirestore(app);

const ERROR_MESSAGES = {
  "auth/invalid-email": "That email address doesn't look right.",
  "auth/missing-password": "Enter your password.",
  "auth/invalid-credential": "Email or password is incorrect.",
  "auth/wrong-password": "Email or password is incorrect.",
  "auth/user-not-found": "Email or password is incorrect.",
  "auth/email-already-in-use": "An account with this email already exists. Sign in instead.",
  "auth/weak-password": "Use a password with at least 6 characters.",
  "auth/too-many-requests": "Too many attempts. Wait a moment and try again.",
  "auth/operation-not-allowed": "This sign-in method isn't turned on yet.",
  "auth/unauthorized-domain": "Sign-in isn't allowed from this address yet.",
  "auth/network-request-failed": "Network error. Check your connection and try again."
};

function friendlyError(error) {
  return ERROR_MESSAGES[error?.code] || "Something went wrong. Please try again.";
}

function displayNameFor(user) {
  if (!user) return "";
  return user.displayName || (user.email ? user.email.split("@")[0] : "Responder");
}

// Class codes leave out 0, O, 1 and I, which are easy to mix up when read from a board.
const CODE_LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const newClassCode = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), byte => CODE_LETTERS[byte % 32]).join("");
const classDoc = code => doc(db, "classes", code);
const memberDoc = (code, uid = SimAuth.user.uid) => doc(db, "classes", code, "members", uid);

// Classes: one document per class, named by its code, with one document per student under it.
const classes = {
  async create(name) {
    const code = newClassCode();
    await setDoc(classDoc(code), {
      name: name.slice(0, 60),
      owner: SimAuth.user.uid,
      ownerName: displayNameFor(SimAuth.user).slice(0, 80),
      createdAt: serverTimestamp()
    });
    return code;
  },

  async mine() {
    const found = await getDocs(query(collection(db, "classes"), where("owner", "==", SimAuth.user.uid)));
    return found.docs.map(item => ({ code: item.id, name: item.data().name }));
  },

  async find(code) {
    const snapshot = await getDoc(classDoc(code));
    return snapshot.exists() ? { code, ...snapshot.data() } : null;
  },

  async join(code) {
    await setDoc(memberDoc(code), { name: displayNameFor(SimAuth.user).slice(0, 80), joinedAt: serverTimestamp() }, { merge: true });
  },

  async isMember(code) {
    return (await getDoc(memberDoc(code))).exists();
  },

  // The latest state of one exercise. A finished one is kept too, so a restart doesn't erase it.
  // Without a name this can't create the document, so a removed student stays removed.
  async share(code, scenarioId, summary) {
    await setDoc(memberDoc(code), {
      runs: { [scenarioId]: summary },
      ...(summary.closed ? { results: { [scenarioId]: summary } } : {})
    }, { merge: true });
  },

  watch(code, onMembers, onError) {
    return onSnapshot(collection(db, "classes", code, "members"), found => onMembers(found.docs.map(item => ({ ...item.data(), uid: item.id }))), onError);
  },

  async remove(code, uid) {
    await deleteDoc(memberDoc(code, uid));
  },

  async leave(code) {
    await deleteDoc(memberDoc(code));
  },

  // Students first: once the class document is gone, nobody could delete them.
  async close(code) {
    const found = await getDocs(collection(db, "classes", code, "members"));
    await Promise.all(found.docs.map(item => deleteDoc(item.ref)));
    await deleteDoc(classDoc(code));
  }
};

const SimAuth = {
  classes,
  ready: false,
  user: null,

  get displayName() {
    return displayNameFor(this.user);
  },

  async signIn(email, password) {
    try {
      await signInWithEmailAndPassword(auth, email.trim(), password);
      return { ok: true };
    } catch (error) {
      return { ok: false, message: friendlyError(error) };
    }
  },

  async signUp(name, email, password) {
    try {
      const credential = await createUserWithEmailAndPassword(auth, email.trim(), password);
      if (name && name.trim()) {
        await updateProfile(credential.user, { displayName: name.trim() });
        SimAuth.user = auth.currentUser;
        announce();
      }
      return { ok: true };
    } catch (error) {
      return { ok: false, message: friendlyError(error) };
    }
  },

  async resetPassword(email) {
    try {
      await sendPasswordResetEmail(auth, email.trim());
      return { ok: true };
    } catch (error) {
      return { ok: false, message: friendlyError(error) };
    }
  },

  async signOut() {
    await firebaseSignOut(auth);
  },

  // Profile: one document per user, readable and writable only by that user.
  async saveProfile(fields) {
    if (!SimAuth.user) return;
    const user = SimAuth.user;
    await setDoc(doc(db, "users", user.uid), {
      displayName: displayNameFor(user),
      email: user.email || "",
      ...fields,
      updatedAt: serverTimestamp()
    }, { merge: true });
  },

  async loadProfile() {
    if (!SimAuth.user) return null;
    const snapshot = await getDoc(doc(db, "users", SimAuth.user.uid));
    return snapshot.exists() ? snapshot.data() : null;
  },

  // Progress: the same save the app keeps in localStorage, stored as JSON text.
  async saveProgress(payload) {
    if (!SimAuth.user) throw new Error("Not signed in");
    await setDoc(doc(db, "progress", SimAuth.user.uid), {
      data: JSON.stringify(payload),
      scenarioTitle: payload?.state?.scenarioTitle || "",
      role: payload?.state?.role || "",
      savedAt: serverTimestamp()
    });
  },

  async loadProgress() {
    if (!SimAuth.user) return null;
    const snapshot = await getDoc(doc(db, "progress", SimAuth.user.uid));
    if (!snapshot.exists()) return null;
    return JSON.parse(snapshot.data().data);
  }
};

function announce() {
  window.dispatchEvent(new CustomEvent("simauth:change", { detail: { user: SimAuth.user } }));
}

window.SimAuth = SimAuth;

onAuthStateChanged(auth, user => {
  SimAuth.user = user;
  SimAuth.ready = true;
  announce();
});
