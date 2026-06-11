import os
import sys
import streamlit.web.cli as stcli

if __name__ == '__main__':
    # Garante que o executável encontra o ficheiro app.py que vai ser extraído temporariamente
    current_dir = os.path.dirname(__file__)
    script_path = os.path.join(current_dir, 'app.py')
    
    sys.argv = [
        "streamlit", 
        "run", 
        script_path, 
        "--global.developmentMode=false"
    ]
    sys.exit(stcli.main())