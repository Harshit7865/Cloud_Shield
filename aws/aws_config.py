"""Create boto3 sessions. Credentials come from your AWS CLI profile (aws configure) - never from code."""
import os

import boto3


def get_session():
    return boto3.Session(profile_name=os.getenv("AWS_PROFILE") or None,
                         region_name=os.getenv("AWS_REGION", "ap-south-1"))
