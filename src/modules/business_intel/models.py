"""Data models for Business and Lead Intelligence."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field


class BusinessLead(BaseModel):
    """Structured information for a local business or commercial lead."""

    name: str = Field(..., description="Business name")
    category: str = Field(default="", description="Industry or business category")
    address: str = Field(default="", description="Physical street address or city/region")
    phone: Optional[str] = Field(default=None, description="Contact phone number")
    website: Optional[str] = Field(default=None, description="Official website URL")
    rating: Optional[float] = Field(default=None, description="Average rating")
    reviews_count: int = Field(default=0, description="Total review count")
    place_id: Optional[str] = Field(default=None, description="Provider place ID or UID")
    source: str = Field(default="business_intel", description="Data source or provider")
