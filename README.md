# MyVault.py
MyVault is a basic password log that runs in Terminal. Narrowing down the amount of passwords you have to remember to one. (The one to get into your Vault)


<img width="855" height="470" alt="Screenshot 2026-11-27 at 1 15 51 PM" src="https://github.com/user-attachments/assets/4ac83116-98ea-4f16-8715-bf5e0f707cc1" />

# Install and setup:

1. Open downloads in Terminal
```bash
cd ~/Downloads
```


2. Install dependencies
```bash
python3 -m pip install "textual==1.0.0" "cryptography>=44,<47"
```


3. Register the "MyVault" command - once

```bash
printf '\nMyVault() { python3 "%s/MyVault.py" "$@"; }\n' "$PWD" >> ~/.zshrc![Uploading Screenshot 2026-11-27 at 1.15.51 PM.png…]()

```


4. Activate it

```bash
source ~/.zshrc
```


5. Launch

```bash
MyVault
```

From that point on, entering "MyVault" into terminal will run the program, and your passwords will be saved

## Note:

1. This keeps track of all your passwords, except one. The one you need to get into your Vault. So ensure you can remember that one.
2. When the .py folder is in downloads, thats when you run the terminal commands. Terminal must also be reading the Downloads folder to run the program. (the first command will switch which folder it is looking at to downloads.)

#Important:
If you forget your password to get into your vault, your out of luck. There is no way to reset your password without it.
I am currently working on a few ways to fix this.
