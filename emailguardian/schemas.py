from pydantic import BaseModel,Field,field_validator,ConfigDict
from typing import Optional,Literal,Any

class AnalyzeRequest(BaseModel):
    subject: str=Field(default="",max_length=998)
    body: str=Field(min_length=1,max_length=200000)
    sender: Optional[str]=Field(default=None,max_length=320)
    reply_to: Optional[str]=Field(default=None,max_length=320)
    urls: list[str]=Field(default_factory=list,max_length=50)
    headers: dict[str,str]=Field(default_factory=dict)
    external_url_reputation: bool=False

class Evidence(BaseModel):
    category: str
    indicator: str
    severity: Literal["info","low","medium","high","critical"]
    detail: str

class AnalysisResponse(BaseModel):
    classification: str
    risk_score: int
    risk_level: str
    uncertainty: str
    evidence: list[Evidence]
    recommendations: list[str]
    model_outputs: dict[str,Any]
    disclaimer: str

class AIExplainRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    classification: str=Field(max_length=100)
    risk_score: int=Field(ge=0,le=100)
    risk_level: str=Field(max_length=50)
    uncertainty: str=Field(max_length=50)
    evidence: list[dict]=Field(default_factory=list,max_length=50)
    signals: dict[str,Optional[float]]=Field(default_factory=dict)
    recommendations: list[str]=Field(default_factory=list,max_length=20)
    @field_validator("evidence")
    @classmethod
    def evidence_schema(cls,items):
        allowed={"category","indicator","severity","detail"}
        for item in items:
            if not isinstance(item,dict) or not set(item).issubset(allowed):raise ValueError("Evidence may contain only category, indicator, severity and detail fields.")
            for key,value in item.items():
                if not isinstance(value,str) or len(value)>500:raise ValueError("Evidence values must be strings under 500 characters.")
        return items
