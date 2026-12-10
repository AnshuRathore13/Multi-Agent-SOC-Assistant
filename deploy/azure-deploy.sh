#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Azure App Service (Container) Deployment Script for Multi-Agent SOC Assistant
# Prerequisites: az CLI logged in (`az login`), Docker running or ACR Tasks enabled.
# =============================================================================

RESOURCE_GROUP="${RESOURCE_GROUP:-rg-soc-assistant}"
LOCATION="${LOCATION:-eastus}"
ACR_NAME="${ACR_NAME:-acrsocassistant$RANDOM}"
APP_PLAN="${APP_PLAN:-plan-soc-assistant}"
WEB_APP_NAME="${WEB_APP_NAME:-app-soc-assistant-$RANDOM}"
IMAGE_NAME="soc-assistant:latest"

echo "1. Creating Resource Group: $RESOURCE_GROUP ($LOCATION)"
az group create --name "$RESOURCE_GROUP" --location "$LOCATION"

echo "2. Creating Azure Container Registry: $ACR_NAME"
az acr create \
  --resource-group "$RESOURCE_GROUP" \
  --name "$ACR_NAME" \
  --sku Basic \
  --admin-enabled true

echo "3. Building and pushing Docker image via ACR Tasks"
az acr build \
  --registry "$ACR_NAME" \
  --image "$IMAGE_NAME" \
  .

ACR_LOGIN_SERVER=$(az acr show --name "$ACR_NAME" --query loginServer -o tsv)
ACR_USER=$(az acr credential show --name "$ACR_NAME" --query username -o tsv)
ACR_PASS=$(az acr credential show --name "$ACR_NAME" --query "passwords[0].value" -o tsv)

echo "4. Creating Linux App Service Plan: $APP_PLAN"
az appservice plan create \
  --name "$APP_PLAN" \
  --resource-group "$RESOURCE_GROUP" \
  --is-linux \
  --sku B1

echo "5. Creating Web App for Containers: $WEB_APP_NAME"
az webapp create \
  --resource-group "$RESOURCE_GROUP" \
  --plan "$APP_PLAN" \
  --name "$WEB_APP_NAME" \
  --deployment-container-image-name "$ACR_LOGIN_SERVER/$IMAGE_NAME"

echo "6. Configuring ACR credentials and Application Settings"
az webapp config container set \
  --name "$WEB_APP_NAME" \
  --resource-group "$RESOURCE_GROUP" \
  --container-image-name "$ACR_LOGIN_SERVER/$IMAGE_NAME" \
  --container-registry-url "https://$ACR_LOGIN_SERVER" \
  --container-registry-user "$ACR_USER" \
  --container-registry-password "$ACR_PASS"

az webapp config appsettings set \
  --resource-group "$RESOURCE_GROUP" \
  --name "$WEB_APP_NAME" \
  --settings \
    APP_ENV=production \
    WEBSITES_PORT=8000 \
    PYTHONPATH=/app/src \
    LLM_PROVIDER="${LLM_PROVIDER:-auto}" \
    VECTOR_STORE_PROVIDER="${VECTOR_STORE_PROVIDER:-auto}" \
    OPENAI_API_KEY="${OPENAI_API_KEY:-}" \
    PINECONE_API_KEY="${PINECONE_API_KEY:-}" \
    PINECONE_INDEX_NAME="${PINECONE_INDEX_NAME:-soc-playbooks}" \
    DATABASE_PATH=/home/data/alerts.db

echo "7. Enabling container logging and health check path"
az webapp log config \
  --name "$WEB_APP_NAME" \
  --resource-group "$RESOURCE_GROUP" \
  --docker-container-logging filesystem

echo "Deployment complete. Health endpoint: https://${WEB_APP_NAME}.azurewebsites.net/health"
