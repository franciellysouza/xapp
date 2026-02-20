import json
from dataclasses import dataclass, asdict
from typing import List, Union, Optional

# ==============================================================================
# 1. CONSTANTES E IDs (Baseado na Norma O-RAN E2SM-RC v5.00)
# ==============================================================================

# Estilos de Serviço (RIC Style Types)
STYLE_CONNECTED_MODE_MOBILITY = 3  # Seção 7.6.4
STYLE_RADIO_ACCESS_CONTROL = 4     # Seção 7.6.5

# Ações de Controle (Control Action IDs)
ACTION_HANDOVER_CONTROL = 1        # Style 3, Action 1 (Handover)
ACTION_UE_ADMISSION = 1            # Style 4, Action 1 (Admission/Connect)
ACTION_RRC_RELEASE = 4             # Style 4, Action 4 (Release/Disconnect)

# IDs de Parâmetros RAN (RAN Parameter IDs)
# -- Para Handover (Seção 8.4.4.1) e Admission (Seção 8.4.5.1) --
ID_TARGET_PRIMARY_CELL_ID = 1      # Structure (Raiz)
ID_CHOICE_TARGET_CELL = 2          # Structure (Choice)
ID_NR_CELL = 3                     # Structure (NR)
ID_NR_CGI = 4                      # Element (NR CGI - ID da Célula)

# -- Para Release (Seção 8.4.5.4) --
ID_REDIRECTED_CARRIER_INFO = 1     # Structure (Raiz)
ID_EUTRA = 2                       # Structure (Choice E-UTRA)
ID_EARFCN = 3                      # Element (Frequência LTE)

# ==============================================================================
# 2. HELPERS PARA ESTRUTURAS ASN.1 (E2SM-RC-IEs)
# ==============================================================================

def create_element_value(value_type: str, value: any):
    """
    Cria um ELEMENT (Nó folha) conforme 'RANParameter-ValueType'.
    Na maioria das tabelas de controle, Key Flag é FALSE.
    """
    return {
        "ranP-Choice-ElementFalse": {
            "ranParameter-value": {
                value_type: value  # Ex: "valueInt", "valueOctS"
            }
        }
    }

def create_structure_value(items: List[dict]):
    """
    Cria uma STRUCTURE (Nó galho) contendo uma lista de parâmetros.
    """
    return {
        "ranP-Choice-Structure": {
            "ranParameter-Structure": {
                "sequence-of-ranParameters": items
            }
        }
    }

def create_ran_param_item(id: int, value_type_dict: dict):
    """
    Cria um item genérico da lista 'sequence-of-ranParameters' ou 'ranP-List'.
    """
    return {
        "ranParameter-ID": id,
        "ranParameter-valueType": value_type_dict
    }

# ==============================================================================
# 3. BUILDERS DAS MENSAGENS E2SM (PAYLOADS)
# ==============================================================================

def build_header(ue_id: int, style: int, action: int):
    """
    Gera o RIC Control Header (Formato 1).
    """
    return {
        "ric-controlHeader-formats": {
            "controlHeader-Format1": {
                "ueID": {
                    # Simulando um gNB-UE-X2AP-ID ou AMF-UE-NGAP-ID
                    "gNB-UEID": {
                        "amf-UE-NGAP-ID": ue_id,
                        "guami": {"pLMNIdentity": "00F110", "aMFRegionID": "80", "aMFSetID": "0004", "aMFPointer": "01"}
                    }
                },
                "ric-Style-Type": style,
                "ric-ControlAction-ID": action,
                "ric-ControlDecision": "accept"
            }
        }
    }

def build_ue_admission_msg(target_nr_cgi_hex: str):
    """
    Cria mensagem para CONECTAR (Admitir) UE em uma célula específica.
    Hierarquia: ID 1 -> ID 2 -> ID 3 -> ID 4 (NR CGI).
    """
    # Nível 4: Valor do NR CGI (Elemento)
    # Ex: "00F11000000010" (PLMN + Cell ID)
    item_cgi = create_ran_param_item(
        ID_NR_CGI,
        create_element_value("valueOctS", target_nr_cgi_hex)
    )

    # Nível 3: NR Cell (Estrutura)
    item_nr_cell = create_ran_param_item(
        ID_NR_CELL,
        create_structure_value([item_cgi])
    )

    # Nível 2: Choice Target Cell (Estrutura)
    item_choice = create_ran_param_item(
        ID_CHOICE_TARGET_CELL,
        create_structure_value([item_nr_cell])
    )

    # Nível 1: Target Primary Cell ID (Raiz)
    item_root = create_ran_param_item(
        ID_TARGET_PRIMARY_CELL_ID,
        create_structure_value([item_choice])
    )

    return {
        "ric-controlMessage-formats": {
            "controlMessage-Format1": {
                "ranP-List": [item_root]
            }
        }
    }

def build_ue_release_msg(redirect_earfcn: int):
    """
    Cria mensagem para DESCONECTAR (Release) com redirecionamento LTE.
    Hierarquia: ID 1 -> ID 2 -> ID 3 (EARFCN).
    """
    # Nível 3: EARFCN (Elemento Inteiro)
    item_earfcn = create_ran_param_item(
        ID_EARFCN,
        create_element_value("valueInt", redirect_earfcn)
    )

    # Nível 2: E-UTRA (Estrutura)
    item_eutra = create_ran_param_item(
        ID_EUTRA,
        create_structure_value([item_earfcn])
    )

    # Nível 1: Redirected Carrier Info (Raiz)
    item_root = create_ran_param_item(
        ID_REDIRECTED_CARRIER_INFO,
        create_structure_value([item_eutra])
    )

    return {
        "ric-controlMessage-formats": {
            "controlMessage-Format1": {
                "ranP-List": [item_root]
            }
        }
    }

def build_handover_msg(target_nr_cgi_hex: str):
    """
    Cria mensagem para HANDOVER (Reconectar em outra célula).
    Usa a mesma estrutura de parâmetros da Admissão (IDs 1, 2, 3, 4).
    """
    # Reutiliza a lógica de construção pois a hierarquia de parâmetros é idêntica
    # na Seção 8.4.4.1 (Handover) e 8.4.5.1 (Admission).
    return build_ue_admission_msg(target_nr_cgi_hex)

# ==============================================================================
# 4. ENVELOPE E2AP (RIC CONTROL REQUEST)
# ==============================================================================

def build_e2ap_control_request(req_id: int, ran_func_id: int, header: dict, message: dict):
    """
    Empacota Header e Message dentro do envelope E2AP.
    """
    return {
        "initiatingMessage": {
            "procedureCode": 4,  # id-RICcontrol
            "criticality": "reject",
            "value": {
                "RICcontrolRequest": {
                    "protocolIEs": [
                        {
                            "id": 29,  # id-RICrequestID
                            "criticality": "reject",
                            "value": {
                                "ricRequestorID": req_id,
                                "ricInstanceID": 1
                            }
                        },
                        {
                            "id": 5,   # id-RANfunctionID
                            "criticality": "reject",
                            "value": ran_func_id
                        },
                        {
                            "id": 22,  # id-RICcontrolHeader
                            "criticality": "reject",
                            "value": header
                        },
                        {
                            "id": 23,  # id-RICcontrolMessage
                            "criticality": "reject",
                            "value": message
                        },
                        {
                            "id": 21,  # id-RICcontrolAckRequest
                            "criticality": "reject",
                            "value": "ack"
                        }
                    ]
                }
            }
        }
    }

# ==============================================================================
# 5. EXECUÇÃO PRINCIPAL
# ==============================================================================

if __name__ == "__main__":
    # --- Configurações do Ambiente (Obter do Simulador) ---
    UE_ID_ALVO = 1001
    RAN_FUNC_ID = 200
    
    # IDs das Células (Exemplo Hexadecimal: PLMN + CellIdentity)
    CELL_ID_A = "00F11000000010" # Célula A
    CELL_ID_B = "00F11000000020" # Célula B (Destino do Handover)
    
    # Frequência LTE para redirecionamento
    LTE_EARFCN = 6200

    print("=== 1. GERANDO MENSAGEM: CONECTAR (ADMISSION) NA CÉLULA A ===")
    header = build_header(UE_ID_ALVO, STYLE_RADIO_ACCESS_CONTROL, ACTION_UE_ADMISSION)
    msg = build_ue_admission_msg(CELL_ID_A)
    e2ap_msg = build_e2ap_control_request(req_id=1, ran_func_id=RAN_FUNC_ID, header=header, message=msg)
    print(json.dumps(e2ap_msg, indent=2))
    print("\n" + "-"*40 + "\n")

    print("=== 2. GERANDO MENSAGEM: HANDOVER (RECONECTAR) PARA CÉLULA B ===")
    header = build_header(UE_ID_ALVO, STYLE_CONNECTED_MODE_MOBILITY, ACTION_HANDOVER_CONTROL)
    msg = build_handover_msg(CELL_ID_B)
    e2ap_msg = build_e2ap_control_request(req_id=2, ran_func_id=RAN_FUNC_ID, header=header, message=msg)
    print(json.dumps(e2ap_msg, indent=2))
    print("\n" + "-"*40 + "\n")

    print("=== 3. GERANDO MENSAGEM: DESCONECTAR (RELEASE) COM REDIRECIONAMENTO LTE ===")
    header = build_header(UE_ID_ALVO, STYLE_RADIO_ACCESS_CONTROL, ACTION_RRC_RELEASE)
    msg = build_ue_release_msg(LTE_EARFCN)
    e2ap_msg = build_e2ap_control_request(req_id=3, ran_func_id=RAN_FUNC_ID, header=header, message=msg)
    print(json.dumps(e2ap_msg, indent=2))