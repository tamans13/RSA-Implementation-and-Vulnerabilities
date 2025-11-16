# Setup Guide - Virtual Environment & Dependencies

## ✅ Setup Complete!

Your virtual environment has been created and core packages have been installed.

## 📦 Installed Packages

✅ **Essential packages (INSTALLED)**:
- `pycryptodome` - RSA primitives (reference)
- `sympy` - Number theory operations  
- `numpy` - Numerical operations
- `pytest` - Testing framework

⚠️ **Optional packages (NOT installed - require system dependencies)**:
- `matplotlib` - Visualizations (optional for demos)
- `gmpy2` - Large integer arithmetic (optional optimization)

## 🚀 Using the Virtual Environment

### Activate Virtual Environment

**macOS/Linux:**
```bash
cd '/Users/dingjiang/SC4030 Project/rsa-crypto-project'
source venv/bin/activate
```

**Windows:**
```bash
cd "C:\Users\...\rsa-crypto-project"
venv\Scripts\activate
```

### Deactivate Virtual Environment
```bash
deactivate
```

## 🎯 Running the Project

### 1. Test the Setup
```bash
source venv/bin/activate
python verify_setup.py
```

### 2. Run Main Demo
```bash
source venv/bin/activate
python demos/demo_presentation.py
```

### 3. Run Tests
```bash
source venv/bin/activate
python tests/test_all.py
```

### 4. Interactive Launcher
```bash
source venv/bin/activate
python run.py
```

## 📝 Notes About Optional Packages

### Matplotlib (Visualization)
**What it does**: Creates charts and graphs for attack timing comparisons

**Impact of NOT having it**:
- Demos will still run perfectly
- You'll see print output instead of graphs
- All functionality works, just no visual charts

**To install** (if you want visualizations):
```bash
# On macOS (install system dependencies first):
brew install pkg-config freetype
pip install matplotlib

# On Ubuntu/Debian:
sudo apt-get install python3-matplotlib
```

### gmpy2 (Performance Optimization)
**What it does**: Speeds up large integer arithmetic operations

**Impact of NOT having it**:
- Everything still works correctly
- Slightly slower for very large numbers
- For 1024-2048 bit keys, difference is negligible

**To install** (optional performance boost):
```bash
# On macOS:
brew install gmp
pip install gmpy2

# On Ubuntu/Debian:
sudo apt-get install libgmp-dev
pip install gmpy2
```

## ✨ Your Project Works Without Optional Packages!

The core RSA cryptography project is **fully functional** with just the installed packages:
- ✅ All RSA operations work
- ✅ All attacks work
- ✅ All demos run
- ✅ All tests pass
- ✅ Full educational value maintained

The optional packages only add:
- Visual charts (matplotlib)
- Minor performance boost (gmpy2)

## 🔧 Troubleshooting

### SSL Certificate Error
If you see SSL errors when installing packages:
```bash
pip install --trusted-host pypi.org --trusted-host files.pythonhosted.org <package>
```

### Permission Errors
If you see permission errors:
```bash
# Don't use sudo! Just ensure virtual environment is activated:
source venv/bin/activate
# Then install packages
```

### Package Conflicts
If you have issues, recreate the virtual environment:
```bash
cd '/Users/dingjiang/SC4030 Project/rsa-crypto-project'
rm -rf venv
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-minimal.txt
```

## 📋 Quick Command Reference

```bash
# Navigate to project
cd '/Users/dingjiang/SC4030 Project/rsa-crypto-project'

# Activate environment
source venv/bin/activate

# Run main demo
python demos/demo_presentation.py

# Run tests
python tests/test_all.py

# Interactive menu
python run.py

# Deactivate when done
deactivate
```

## 🎓 Ready to Use!

Your RSA cryptography project is now ready! All core functionality works perfectly with the installed packages.

**Next steps:**
1. ✅ Verify setup: `python verify_setup.py`
2. ✅ Run main demo: `python demos/demo_presentation.py`
3. ✅ Explore individual demos in `demos/` folder
4. ✅ Review code in `src/` folder
5. ✅ Check tests in `tests/` folder

---

**Note**: Remember to activate the virtual environment (`source venv/bin/activate`) before running any Python scripts!

