"""Local, masked setup. Never pass a key on the command line."""
import os
from pathlib import Path
import tkinter as tk
from tkinter import ttk
import webbrowser
import win32crypt

def main():
    window = tk.Tk()
    window.title("Sentinel | Private OpenAI setup")
    window.attributes("-topmost", True)
    box = ttk.Frame(window, padding=24)
    box.pack(fill="both",expand=True)
    ttk.Label(box,text="Connect OpenAI to Sentinel", font=("Segoe UI",16,"bold")).pack(anchor="w")
    ttk.Label(box,text="Use a project key with permission to create Responses.\nEnter it only here. This window makes no API requests.").pack(anchor="w",pady=10)
    ttk.Button(box,text="Open OpenAI API keys in your browser",command=lambda:webbrowser.open("https://platform.openai.com/api-keys")).pack(anchor="w")
    entry=ttk.Entry(box,show="•",width=54)
    entry.pack(fill="x",pady=14)
    info=ttk.Label(box,text="Windows will encrypt the key for this account.")
    info.pack(anchor="w")
    def save(*args):
        key=entry.get().strip()
        if not key.startswith("sk-") or len(key)<24 or not key.isascii() or not key.isprintable() or " " in key:
            info.configure(text="Enter a complete OpenAI project key beginning with sk-.")
            return
        try:
            path=Path(os.environ["LOCALAPPDATA"])/"SocLabBackend"/"openai.dpapi"
            path.parent.mkdir(exist_ok=True,parents=True)
            blob=win32crypt.CryptProtectData(key.encode(),"Sentinel",None,None,None,1)
            tmp=path.with_suffix(".new")
            tmp.write_bytes(blob)
            tmp.replace(path)
        except Exception:
            info.configure(text="Could not save the encrypted key. Check your Windows account.")
            return
        entry.delete(0,"end")
        entry.configure(state="disabled")
        button.configure(state="disabled")
        info.configure(text="Saved locally. Return to Sentinel to check the connection.")
        window.after(2200,window.destroy)
    button=ttk.Button(box,text="Encrypt and save",command=save)
    button.pack(anchor="e",pady=(12,0))
    window.bind("<Return>",save)
    entry.focus_set()
    window.mainloop()

if __name__=="__main__":
    main()
