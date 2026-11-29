"""Standalone Windows face enrollment/recognition GUI with UDP Wireshark events.
Requires opencv-contrib-python, numpy, Pillow, yunet.onnx, sface.onnx.
"""
import json  # standard library modules json storage password security udp networking and timestamps  read and write account records and network event data
import hashlib  # derive password hashes without storing the original password
import hmac  # compare password hashes without an early exit on mismatched characters
import os  # generate random salts and replace the account file
import re  # validate usernames and enrollment names
import socket  # send audit messages to the local udp port
import time  # measure elapsed time between automatic logs
import uuid  # give each application session a unique identifier
from datetime import datetime  # attach local timestamps to security events
from pathlib import Path  # build file paths that work independently of the working directory
import tkinter as tk  # create the application window and gui variables
from tkinter import ttk, messagebox, simpledialog  # provide themed widgets and popup dialogs

import cv2  # third party libraries opencv inference numpy feature arrays pillow gui images  access the webcam and run the face detection and recognition models
import numpy as np  # store and load numerical face templates
from PIL import Image, ImageTk  # convert camera frames into images that tkinter can display
from liveness import LivenessDetector

BASE = Path(__file__).resolve().parent  # resolve paths relative to this script regardless of the terminal working directory
MODELS = BASE / "models"  # location of the yunet and sface model files
FACES = BASE / "faces"  # location of the saved face feature vectors
THRESHOLD = 0.30  # minimum cosine similarity for a recognized face this is not a probability
UDP_ADDRESS = ("127.0.0.1", 5005)  # loopback keeps audit packets on this computer for wireshark capture
ACCOUNTS_PATH = BASE / "accounts.json"  # local account database containing roles and password hashes


def hash_password(password, salt=None):  # store salted pbkdf2 hashes rather than plaintext passwords
    salt = salt or os.urandom(16)  # generate a unique random salt for new passwords reuse it during verification
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 300000)  # repeated sha 256 derivation increases the cost of password guessing
    return {"salt": salt.hex(), "hash": derived.hex()}


def verify_password(password, record):  # recompute the stored hash and compare using a timing resistant comparison
    try:
        actual = hash_password(password, bytes.fromhex(record["salt"]))["hash"]
        return hmac.compare_digest(actual, record["hash"])
    except (KeyError, ValueError, TypeError):
        return False



class FaceGUI:  # main application account management camera processing interface and audit events
    def __init__(self, root):
        self.root = root
        root.title("Facial Authentication & Network Logging — Accounts")
        root.geometry("1100x790")
        root.minsize(860, 650)
        self.detector = cv2.FaceDetectorYN.create(str(MODELS / "yunet.onnx"), "", (320, 320), 0.9)  # load yunet for detection and sface for alignment embeddings and matching
        self.recognizer = cv2.FaceRecognizerSF.create(str(MODELS / "sface.onnx"), "")
        self.liveness_detector = LivenessDetector(MODELS / "MiniFASNetV2.onnx")
        self.accounts = self.load_accounts()  # load the persistent account database and initialize the logged out state
        self.current_user = None  # no authenticated user is available until login succeeds
        self.enrolled = {}
        self.load_faces()
        self.cap = None  # no camera is active initially
        self.mode = "stopped"
        self.frame = None  # clear the saved camera frame
        self.faces = None
        self.results = []  # clear the cached recognition results
        self.session_id = str(uuid.uuid4())  # correlate udp events from the same application session
        self.attempt_id = 0  # start counting recognition attempts from zero for this session
        self.last_auto_log = 0.0
        self.sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # udp is connectionless delivery is not guaranteed and no listener is required

        self.app_frame = ttk.Frame(root)  # both top level views must be children of the tk root  create the main application frame before switching between views
        self.login_frame = ttk.Frame(root, padding=25)
        self.build_login()

        top = ttk.Frame(self.app_frame, padding=12)  # header and primary camera controls
        top.pack(fill="x")
        ttk.Label(top, text="Facial Authentication System", font=("Segoe UI", 18, "bold")).pack(anchor="w")
        ttk.Label(top, text="Local webcam  •  YuNet / SFace  •  UDP 127.0.0.1:5005").pack(anchor="w")

        controls = ttk.Frame(self.app_frame, padding=(12, 0, 12, 10))
        controls.pack(fill="x")
        ttk.Label(controls, text="Person's name:").pack(side="left")
        self.name = tk.StringVar()
        ttk.Entry(controls, textvariable=self.name, width=18).pack(side="left", padx=6)
        ttk.Button(controls, text="Enroll Mode", command=lambda: self.start("enroll")).pack(side="left", padx=3)
        ttk.Button(controls, text="Save Face", command=self.save_face).pack(side="left", padx=3)
        ttk.Button(controls, text="Recognition Mode", command=lambda: self.start("recognize")).pack(side="left", padx=3)
        ttk.Button(controls, text="Log Attempt", command=self.log_attempt).pack(side="left", padx=3)
        ttk.Button(controls, text="Stop Camera", command=self.stop).pack(side="left", padx=3)

        options = ttk.Frame(self.app_frame, padding=(12, 0, 12, 10))  # optional periodic recognition logging and live status text
        options.pack(fill="x")
        self.auto_log = tk.BooleanVar(value=False)  # automatic logging is disabled until the user selects the checkbox
        ttk.Checkbutton(options, text="Automatically log visible faces every 2 seconds", variable=self.auto_log,
                        command=lambda: setattr(self, "last_auto_log", 0.0)).pack(side="left")
        self.status = tk.StringVar(value="Ready. Select Enroll Mode or Recognition Mode.")
        ttk.Label(options, textvariable=self.status).pack(side="right")

        self.video = ttk.Label(self.app_frame, anchor="center", text="Webcam preview", background="#18212c", foreground="white")  # preview widget holds the processed webcam frame
        self.video.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        bottom = ttk.Frame(self.app_frame, padding=(12, 0, 12, 12))  # account management toolbar enrolled identities and recent audit events
        bottom.pack(fill="x")
        account_controls = ttk.Frame(self.app_frame, padding=(12, 0, 12, 8))
        account_controls.pack(fill="x")
        self.user_status = tk.StringVar(value="Not logged in")
        ttk.Label(account_controls, textvariable=self.user_status).pack(side="left", padx=(0, 12))
        self.admin_buttons = []  # these controls are enabled only for users with the admin role
        for title, command in (("Create Account", self.create_account), ("Delete Face", self.delete_face)):
            btn = ttk.Button(account_controls, text=title, command=command)
            btn.pack(side="left", padx=3)
            self.admin_buttons.append(btn)
        self.delete_account_button = ttk.Button(account_controls, text="Delete Account", command=self.delete_account)  # account deletion is reserved for the root administrator
        self.delete_account_button.pack(side="left", padx=3)
        ttk.Button(account_controls, text="Change Password", command=self.change_password).pack(side="left", padx=3)
        ttk.Button(account_controls, text="Logout", command=self.logout).pack(side="right", padx=3)

        self.people = tk.StringVar()
        self.refresh_people()
        ttk.Label(bottom, textvariable=self.people).pack(anchor="w")
        ttk.Label(bottom, text="Recent events:").pack(anchor="w")
        self.event_box = tk.Text(bottom, height=7, state="disabled", font=("Consolas", 9))
        self.event_box.pack(fill="x")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.show_login()
        root.after(30, self.tick)  # schedule the first camera update using tkinter rather than blocking the gui

    def load_accounts(self):  # read the json account database or create the initial root account
        if ACCOUNTS_PATH.exists():  # reuse existing accounts instead of recreating the default administrator
            with ACCOUNTS_PATH.open("r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("accounts.json is invalid")
            return data
        accounts = {"root": {"role": "admin", **hash_password("toor"), "change_required": True}}  # starter credentials for a local demonstration change on first login
        self.save_accounts(accounts)
        return accounts

    def save_accounts(self, accounts=None):  # write to a temporary file and replace the original to reduce partial write risk
        data = self.accounts if accounts is None else accounts
        tmp = ACCOUNTS_PATH.with_suffix(".json.tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, ACCOUNTS_PATH)  # replace the old database only after the temporary file is written

    def send_security_event(self, event, **details):  # serialize security metadata as json and transmit it over localhost udp
        payload = {"event": event, "timestamp": datetime.now().astimezone().isoformat(),
                   "session_id": self.session_id, **details}
        try:
            self.sender.sendto(json.dumps(payload).encode("utf-8"), UDP_ADDRESS)
        except OSError as exc:
            if hasattr(self, "event_box"):
                self.append_event(f"UDP error: {exc}")

    def build_login(self):  # build the login form with masked password input and enter key support
        box = self.login_frame
        ttk.Label(box, text="Facial Authentication — Account Login", font=("Segoe UI", 19, "bold")).pack(pady=(60, 20))
        ttk.Label(box, text="Username").pack(anchor="center")
        self.login_username = tk.StringVar()
        ttk.Entry(box, textvariable=self.login_username, width=35).pack(pady=(2, 12))
        ttk.Label(box, text="Password").pack(anchor="center")
        self.login_password = tk.StringVar()
        pwd_entry = ttk.Entry(box, textvariable=self.login_password, show="*", width=35)
        pwd_entry.pack(pady=(2, 15))
        pwd_entry.bind("<Return>", lambda _e: self.login())  # allow the enter key to submit the login form
        ttk.Button(box, text="Login", command=self.login).pack()
        ttk.Label(box, text="New accounts are created by the administrator.").pack(pady=14)

    def show_login(self):  # switch from the application view back to the login screen
        self.app_frame.pack_forget()
        self.login_password.set("")  # clear the password field so the previous entry is not retained in the form
        self.login_frame.pack(fill="both", expand=True)

    def login(self):  # authenticate the account password before showing the camera interface
        username = self.login_username.get().strip()
        password = self.login_password.get()
        record = self.accounts.get(username)  # look up the account using the exact username entered
        success = bool(record and verify_password(password, record))  # unknown users and incorrect passwords produce the same failure response
        self.send_security_event("login_attempt", username=username, result="success" if success else "failure")
        self.login_password.set("")  # clear the password field so the previous entry is not retained in the form
        if not success:
            messagebox.showerror("Login failed", "Incorrect username or password")
            return
        self.current_user = username  # record the authenticated identity and enable permitted controls
        self.login_frame.pack_forget()
        self.app_frame.pack(fill="both", expand=True)
        self.user_status.set(f"Signed in: {username} ({record.get('role', 'user')})")
        for btn in self.admin_buttons:
            btn.configure(state="normal" if self.is_admin() else "disabled")
        self.delete_account_button.configure(state="normal" if self.is_root_admin() else "disabled")  # enable account deletion only when the signed in user is root with the admin role
        if record.get("change_required"):  # prompt the user to replace the default password during initial setup
            messagebox.showwarning("Change default password", "The root/toor password is only for initial setup. Please change it now.")
            self.change_password(force=True)

    def is_admin(self):  # central role check shared by privileged operations
        return bool(self.current_user and self.accounts.get(self.current_user, {}).get("role") == "admin")

    def logout(self):  # stop camera and automatic logging before returning to the login screen
        if self.current_user is None:
            return
        self.stop()
        self.auto_log.set(False)
        self.send_security_event("logout", username=self.current_user)
        self.current_user = None  # no authenticated user is available until login succeeds
        self.show_login()

    def change_password(self, force=False):  # verify the old password validate the replacement and save a fresh salted hash
        if self.current_user is None:
            return
        current = simpledialog.askstring("Change Password", "Current password:", show="*", parent=self.root)
        if current is None or not verify_password(current, self.accounts[self.current_user]):
            messagebox.showerror("Password", "Current password was incorrect or change canceled")
            return
        new = simpledialog.askstring("Change Password", "New password (at least 8 characters):", show="*", parent=self.root)
        if not new or len(new) < 8:
            messagebox.showwarning("Password", "Password must be at least 8 characters")
            return
        confirm = simpledialog.askstring("Change Password", "Confirm new password:", show="*", parent=self.root)
        if new != confirm:  # check that the new password was entered consistently
            messagebox.showwarning("Password", "Passwords did not match")
            return
        self.accounts[self.current_user].update(hash_password(new))  # replace the old salt and hash with newly generated password data
        self.accounts[self.current_user]["change_required"] = False  # mark the default password change as completed
        self.save_accounts()
        self.send_security_event("password_changed", username=self.current_user)
        messagebox.showinfo("Password", "Password changed successfully")

    def create_account(self):  # administrators can create ordinary user accounts with validated usernames
        if not self.is_admin():
            return
        username = simpledialog.askstring("Create Account", "New username (letters, digits, _ or -):", parent=self.root)
        if username is None:
            return
        username = username.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", username) or username in self.accounts:
            messagebox.showwarning("Create Account", "Invalid or existing username")
            return
        password = simpledialog.askstring("Create Account", "Password (at least 8 characters):", show="*", parent=self.root)
        if not password or len(password) < 8:
            messagebox.showwarning("Create Account", "Password must be at least 8 characters")
            return
        confirm = simpledialog.askstring("Create Account", "Confirm password:", show="*", parent=self.root)
        if password != confirm:
            messagebox.showwarning("Create Account", "Passwords do not match")
            return
        self.accounts[username] = {"role": "user", **hash_password(password), "change_required": False}  # new accounts receive the user role never administrator privileges
        self.save_accounts()
        self.send_security_event("account_created", actor=self.current_user, username=username)
        self.append_event(f"Account created: {username}")
        messagebox.showinfo("Create Account", f"Created account {username}")

    def is_root_admin(self):  # check both the reserved username and the account role
        """Require both the reserved username and the administrator role."""
        return self.current_user == "root" and self.is_admin()

    def delete_account(self):  # open the account deletion dialog after checking root permissions
        """Allow root to permanently remove a non-admin login account."""
        if not self.is_root_admin():  # do not rely solely on the disabled gui button for authorization
            messagebox.showerror("Access denied", "Only the root administrator can delete accounts.")
            return

        usernames = sorted(name for name, record in self.accounts.items()  # protect root and any other administrator records from deletion
                           if name != "root" and record.get("role") != "admin")
        if not usernames:
            messagebox.showinfo("Delete Account", "No user accounts are available to delete.")
            return

        dialog = tk.Toplevel(self.root)  # a read only drop down prevents typing an invalid username
        dialog.title("Delete Account")
        dialog.geometry("420x190")
        dialog.transient(self.root)
        dialog.grab_set()  # direct interaction to this popup until it is closed
        ttk.Label(dialog, text="Choose the account to permanently delete:").pack(pady=(15, 8))
        chosen = tk.StringVar(value=usernames[0])
        ttk.Combobox(dialog, textvariable=chosen, values=usernames,
                     state="readonly", width=30).pack(pady=5)
        ttk.Label(dialog, text="Enrolled face templates are not deleted.").pack(pady=5)

        def confirm_delete():
            username = chosen.get()  # recheck permissions and the selected record before committing  read the username selected in the dropdown menu
            record = self.accounts.get(username)  # look up the account using the exact username entered
            if (not self.is_root_admin() or username == "root" or
                    record is None or record.get("role") == "admin"):
                messagebox.showerror("Delete Account", "Account cannot be deleted.", parent=dialog)
                return
            if not messagebox.askyesno("Confirm deletion",
                    f"Permanently delete account '{username}'?", parent=dialog):
                return

            updated = self.accounts.copy()  # save a copy first so a failed disk write leaves memory unchanged
            del updated[username]  # remove the selected login record from the copied database
            try:
                self.save_accounts(updated)
            except OSError as exc:
                messagebox.showerror("Delete Account", str(exc), parent=dialog)
                return
            self.accounts = updated  # update the active account dictionary after the file is saved successfully

            self.send_security_event("account_deleted", actor=self.current_user, username=username)  # send an audit event without including password hashes or salts
            self.append_event(f"Account deleted: {username}")
            dialog.destroy()
            messagebox.showinfo("Delete Account", f"Deleted account '{username}'.")

        ttk.Button(dialog, text="Delete Selected Account", command=confirm_delete).pack(pady=10)

    def delete_face(self):  # remove selected biometric templates independently of login accounts
        if not self.is_admin():
            return
        self.load_faces()
        self.refresh_people()
        if not self.enrolled:
            messagebox.showinfo("Delete Face", "No enrolled faces found")
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("Delete Enrolled Face")
        dialog.geometry("350x170")
        dialog.transient(self.root)
        dialog.grab_set()  # direct interaction to this popup until it is closed
        ttk.Label(dialog, text="Choose the enrolled face to delete:").pack(pady=(15, 8))
        chosen = tk.StringVar(value=next(iter(self.enrolled)))
        ttk.Combobox(dialog, textvariable=chosen, values=list(self.enrolled), state="readonly").pack(pady=5)
        def confirm_delete():
            name = chosen.get()
            matching = [p for p in FACES.glob("*_face.npy")  # match the display name back to its stored numpy feature file
                        if p.stem.removesuffix("_face").replace("_", " ").title() == name]
            if not matching:
                messagebox.showerror("Delete Face", "Face file not found", parent=dialog)
                return
            if not messagebox.askyesno("Delete Face", f"Permanently delete {name}'s enrolled face?", parent=dialog):
                return
            try:
                for file in matching:
                    file.unlink()
                self.load_faces()
                self.refresh_people()
                if self.mode == "recognize" and not self.enrolled:
                    self.stop()
                self.send_security_event("face_deleted", actor=self.current_user, identity=name)
                self.append_event(f"Face deleted: {name}")
                dialog.destroy()
            except OSError as exc:
                messagebox.showerror("Delete Face", str(exc), parent=dialog)
        ttk.Button(dialog, text="Delete Selected Face", command=confirm_delete).pack(pady=12)

    def load_faces(self):  # rebuild the in memory gallery of enrolled face embeddings from disk
        self.enrolled.clear()  # discard cached templates before reloading the current files
        for path in sorted(FACES.glob("*_face.npy")):
            name = path.stem.removesuffix("_face").replace("_", " ").title()
            self.enrolled[name] = np.load(path, allow_pickle=False)  # load numerical arrays without allowing pickled python objects

    def refresh_people(self):  # update the on screen list of enrolled identities
        self.people.set("Enrolled: " + (", ".join(self.enrolled) or "none"))

    def append_event(self, message):  # temporarily unlock the read only event display to append a new message
        self.event_box.configure(state="normal")
        self.event_box.insert("end", message + "\n")
        self.event_box.see("end")
        self.event_box.configure(state="disabled")

    def start(self, mode):  # start enrollment or recognition enrollment requires administrator privileges
        if self.current_user is None or (mode == "enroll" and not self.is_admin()):
            return
        if mode == "recognize" and not self.enrolled:
            messagebox.showinfo("No faces", "Please enroll at least one face first.")
            return
        if self.cap is None:
            self.cap = cv2.VideoCapture(0, cv2.CAP_DSHOW)  # capdshow avoids some windows camera backend issues fall back to default  open the default camera using the windows directshow backend
            if not self.cap.isOpened():
                self.cap.release()  # release the camera so other programs can access it
                self.cap = cv2.VideoCapture(0)  # try the default backend if directshow cannot open the camera
            if not self.cap.isOpened():
                self.cap.release()  # release the camera so other programs can access it
                self.cap = None
                messagebox.showerror("Webcam", "Cannot access webcam. Close other apps that may be using it.")
                return
            self.cap.set(cv2.CAP_PROP_FRAME_WIDTH, 1280)  # request 720p capture actual resolution depends on the camera driver
            self.cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 720)
        self.mode = mode
        self.last_auto_log = 0.0
        self.status.set("Enrollment: show exactly one face" if mode == "enroll" else "Recognition running")

    def stop(self):  # release camera resources and clear cached frames and recognition results
        self.mode = "stopped"
        self.frame = None  # clear the saved camera frame
        self.faces = None
        self.results = []  # clear the cached recognition results
        if self.cap is not None:
            self.cap.release()  # release the camera so other programs can access it
            self.cap = None
        self.video.configure(image="", text="Webcam stopped")
        self.video.image = None
        self.status.set("Camera stopped")

    def save_face(self):  # enroll exactly one visible face and store its embedding not the raw image
        if not self.is_admin():
            return
        if self.mode != "enroll" or self.frame is None or self.faces is None or len(self.faces) != 1:
            messagebox.showinfo("Enrollment", "Select Enroll Mode and show exactly one face before saving.")
            return
        name = self.name.get().strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,49}", name):
            messagebox.showwarning("Name", "Enter a name using letters, numbers, spaces, _ or - (max 50 chars).")
            return
        filename = re.sub(r"[ -]+", "_", name).strip("_") + "_face.npy"  # normalize the validated name into a local template filename
        target = FACES / filename
        if target.exists() and not messagebox.askyesno("Overwrite", f"Replace enrollment for {name}?"):
            return
        try:
            FACES.mkdir(parents=True, exist_ok=True)
            aligned = self.recognizer.alignCrop(self.frame, self.faces[0])  # align facial landmarks before extracting the sface feature vector
            features = self.recognizer.feature(aligned)  # extract a numerical representation of the aligned face
            np.save(target, features)  # persist the numerical embedding for future cosine comparisons  save the face feature vector as a numpy file
            self.load_faces()
            self.refresh_people()
            self.append_event(f"Enrolled {name}: {target.name}")
            self.send_security_event("face_enrolled", actor=self.current_user, identity=name)
            self.status.set(f"Enrolled {name}")
        except cv2.error as exc:
            messagebox.showerror("Enrollment error", str(exc))

    def log_attempt(self):  # emit one udp recognition record per detected face in the current attempt
        if self.current_user is None:
            return
        if self.mode != "recognize" or not self.results:
            self.status.set("No visible recognized/unknown faces to log")
            return
        self.attempt_id += 1  # multiple faces in a single logging operation share the attempt identifier  assign a new identifier to this recognition attempt
        timestamp = datetime.now().astimezone().isoformat()
        for result in self.results:  # send an individual event for each face detected in the frame
            event = {
                "session_id": self.session_id,
                "attempt_id": self.attempt_id,
                "timestamp": timestamp,
                "event": "recognition_attempt",
                "face_count": len(self.results),
                "threshold": THRESHOLD,
                "logged_by": self.current_user,  # identify the account that initiated the recognition logging
                **result,
            }
            payload = json.dumps(event, separators=(",", ":"))  # compact json is easy to inspect in wireshark packet payloads
            try:
                self.sender.sendto(payload.encode("utf-8"), UDP_ADDRESS)  # encode the event as bytes and send it to the loopback address
                self.append_event(f"#{self.attempt_id} {result['result']} "
                                  f"{result['identity'] or 'Unknown'} score={result['similarity']:.3f}")
            except OSError as exc:
                self.append_event(f"UDP send failed: {exc}")
        self.status.set(f"Logged attempt #{self.attempt_id} via UDP :5005")

    def tick(self):  # periodic frame processing callback tkinter schedules the next iteration
        try:
            if self.current_user is not None and self.cap is not None and self.mode != "stopped":
                ok, frame = self.cap.read()  # read a fresh frame from the active webcam
                if ok:
                    self.frame = frame
                    h, w = frame.shape[:2]
                    self.detector.setInputSize((w, h))  # yunet needs the actual frame dimensions before detection
                    _, self.faces = self.detector.detect(frame)
                    preview = frame.copy()  # draw overlays on a copy to preserve the original inference frame
                    self.results = []  # clear the cached recognition results
                    if self.faces is not None:  # process detected faces only when the detector returns results
                        for index, face in enumerate(self.faces, start=1):
                            x, y, fw, fh = map(int, face[:4])  # first four detector values describe the face bounding box
                            if self.mode == "enroll":  # show detection feedback without comparing faces during enrollment
                                label, color = "Face detected", (0, 255, 0)
                            else:
                                aligned = self.recognizer.alignCrop(frame, face)  # generate an embedding for the currently detected face
                                features = self.recognizer.feature(aligned)  # extract a numerical representation of the aligned face
                                scores = {name: float(self.recognizer.match(ref, features,  # compare against each stored embedding using cosine similarity
                                    cv2.FaceRecognizerSF_FR_COSINE)) for name, ref in self.enrolled.items()}
                                best_name = max(scores, key=scores.get)  # select the highest scoring enrolled identity
                                score = scores[best_name]
                                recognition_pass = score >= THRESHOLD
                                is_live, liveness_score = self.liveness_detector.predict(
                                    frame, (x, y, fw, fh)
                                )
                                liveness_pass = is_live
                                authenticated = recognition_pass and liveness_pass
                                result = (
                                    "spoof" if not liveness_pass else
                                    "recognized" if recognition_pass else "unknown"
                                )
                                identity = best_name if recognition_pass else None
                                if not liveness_pass:
                                    label = f"SPOOF | {identity or 'Unknown'} {score:.3f}"
                                    color = (0, 165, 255)
                                elif authenticated:
                                    label = f"{identity} | {score:.3f} | LIVE"
                                    color = (0, 255, 0)
                                else:
                                    label = f"Unknown | {score:.3f} | LIVE"
                                    color = (0, 0, 255)
                                self.results.append({"face_index": index,
                                                     "result": result,
                                                     "identity": identity,
                                                     "similarity": round(score, 4),
                                                     "recognition_pass": recognition_pass,
                                                     "liveness": "live" if liveness_pass else "spoof",
                                                     "liveness_score": round(liveness_score, 4),
                                                     "bbox": [x, y, fw, fh]})
                            cv2.rectangle(preview, (x, y), (x + fw, y + fh), color, 2)  # outline color shows the authentication result
                            cv2.putText(preview, label, (max(0, x), max(20, y - 10)),
                                        cv2.FONT_HERSHEY_SIMPLEX, 0.65, color, 2)
                    if self.mode == "recognize" and self.auto_log.get() and self.results:
                        now = time.monotonic()  # monotonic time avoids wall clock adjustments affecting the interval
                        if now - self.last_auto_log >= 2.0:
                            self.last_auto_log = now  # record the time of the latest automatic logging operation
                            self.log_attempt()
                    rgb = cv2.cvtColor(preview, cv2.COLOR_BGR2RGB)  # display bgr opencv frames in tkinter via pillow  convert the opencv color order into the color order expected by pillow
                    img = Image.fromarray(rgb)
                    available_w = max(320, self.video.winfo_width() - 12)
                    available_h = max(240, self.video.winfo_height() - 12)
                    img.thumbnail((available_w, available_h), Image.Resampling.LANCZOS)  # fit the preview to the widget without changing the inference resolution
                    photo = ImageTk.PhotoImage(img)
                    self.video.configure(image=photo, text="")
                    self.video.image = photo  # keep a python reference so tkinter does not lose the displayed image
                else:
                    self.status.set("Could not read webcam frame")
        except (cv2.error, ValueError, KeyError) as exc:
            self.status.set(f"Processing error: {exc}")
        self.root.after(30, self.tick)  # schedule another iteration even after a handled processing error

    def close(self):  # release hardware and socket resources before destroying the window
        self.stop()
        self.sender.close()  # close the udp socket before exiting the application
        self.root.destroy()


if __name__ == "__main__":  # start the gui only when this file is executed directly
    app = tk.Tk()
    try:
        FaceGUI(app)
        app.mainloop()  # start the tkinter event loop and wait for user interactions
    except Exception as exc:
        messagebox.showerror("Startup error", str(exc))
        app.destroy()
