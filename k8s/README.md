# CyberTrack Kubernetes Deployment

This directory contains the Kubernetes manifests used to deploy CyberTrack
on the local K3s cluster.

## Architecture

- backend.yaml: Backend Deployment and ClusterIP Service.
- frontend.yaml: Frontend Deployment and ClusterIP Service.
- ingress.yaml: Traefik Ingress routing HTTP traffic to the frontend.

## Prerequisites

- A running K3s cluster.
- CyberTrack backend and frontend images available locally in K3s.
- A Kubernetes Secret named cybertrack-secrets.

## Required Kubernetes Secret

The backend requires the following keys:

- MONGO_APP_USERNAME
- MONGO_APP_PASSWORD
- JWT_SECRET
- CORS_ORIGIN

Create the Secret in the cluster using secure values.
Do not commit Secret values or credentials to Git.

## Deploy

Apply the manifests:

    sudo k3s kubectl apply -f k8s/

Check deployments:

    sudo k3s kubectl get deployments

Check pods:

    sudo k3s kubectl get pods

Check services and ingress:

    sudo k3s kubectl get services
    sudo k3s kubectl get ingress

## Access

The application is exposed through the Traefik Ingress.
In the current VirtualBox setup, access it from the Windows host at:

    http://localhost:8080

## Notes

- Images use imagePullPolicy: Never because they are loaded locally into K3s.
- The backend currently connects to MongoDB at 172.18.0.10.
- The MongoDB address and local image-loading setup are specific to the current VM environment.
