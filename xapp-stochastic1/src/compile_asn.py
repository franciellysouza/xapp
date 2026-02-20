import sys
from pycrate_asn1c.asnproc import compile_asn_files

# Se o erro persistir, vamos tentar o wrapper direto que o pycrate usa internamente
try:
    files = ["E2SM-RC-R003-v03.00.asn1", "E2SM-R003-v03.00.asn1"]
    # Tenta usar a função principal de compilação
    compile_asn_files(files, outname="e2sm_rc", ext=True)
    print("Sucesso! Arquivo e2sm_rc.py gerado.")
except Exception as e:
    print(f"Erro ao compilar: {e}")
    print("\n--- TENTATIVA MANUAL ---")
    # Se falhar, vamos tentar rodar o módulo como script via OS
    import os
    cmd = "python3 -m pycrate_asn1c -ext E2SM-RC-R003-v03.00.asn1 E2SM-R003-v03.00.asn1 -o e2sm_rc"
    os.system(cmd)