from .custom_xapp import XappStochastic

def launchXapp():
    """
    Entrypoint chamado no xApp Dockerfile.
    """
    xapp_instance = XappStochastic() # Instanciando a xApp 
    xapp_instance.start() # Iniciando a xApp

if __name__ == "__main__":
    launchXapp()