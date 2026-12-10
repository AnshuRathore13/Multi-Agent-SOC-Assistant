# =============================================================================
# PowerShell Deployment Script for Azure App Service (Containers)
# =============================================================================
param(
    [string]$ResourceGroup = "rg-soc-assistant",
    [string]$Location = "eastus",
    [string]$AcrName = "acrsocassistant$(Get-Random -Maximum 9999)",
    [string]$AppPlan = "plan-soc-assistant",
    [string]$WebAppName = "app-soc-assistant-$(Get-Random -Maximum 9999)"
)

$ErrorActionPreference = "Stop"

az group create --name $ResourceGroup --location $Location
az acr create --resource-group $ResourceGroup --name $AcrName --sku Basic --admin-enabled true
az acr build --registry $AcrName --image soc-assistant:latest .

$AcrServer = az acr show --name $AcrName --query loginServer -o tsv
$AcrUser = az acr credential show --name $AcrName --query username -o tsv
$AcrPass = az acr credential show --name $AcrName --query "passwords[0].value" -o tsv

az appservice plan create --name $AppPlan --resource-group $ResourceGroup --is-linux --sku B1
az webapp create --resource-group $ResourceGroup --plan $AppPlan --name $WebAppName --deployment-container-image-name "$AcrServer/soc-assistant:latest"

az webapp config container set `
  --name $WebAppName `
  --resource-group $ResourceGroup `
  --container-image-name "$AcrServer/soc-assistant:latest" `
  --container-registry-url "https://$AcrServer" `
  --container-registry-user $AcrUser `
  --container-registry-password $AcrPass

az webapp config appsettings set `
  --resource-group $ResourceGroup `
  --name $WebAppName `
  --settings `
    APP_ENV=production `
    WEBSITES_PORT=8000 `
    PYTHONPATH=/app/src `
    LLM_PROVIDER=auto `
    VECTOR_STORE_PROVIDER=auto `
    PINECONE_INDEX_NAME=soc-playbooks `
    DATABASE_PATH=/home/data/alerts.db `
    OPENAI_API_KEY="$env:OPENAI_API_KEY" `
    PINECONE_API_KEY="$env:PINECONE_API_KEY"

Write-Host "Deployed to https://$WebAppName.azurewebsites.net/health"
