from datetime import datetime
from typing import Optional, List, Literal
from pydantic import BaseModel, Field, field_validator
import html

class UserLogin(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=72)

    @field_validator('email')
    @classmethod
    def validate_email(cls, value):
        import re
        value = value.strip().lower()
        if not re.fullmatch(r'[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+', value):
            raise ValueError('Alamat email tidak valid.')
        return value

class UserResponse(BaseModel):
    id: int
    username: str
    email: Optional[str] = None
    full_name: str
    role: str

    class Config:
        from_attributes = True

class UserChangePassword(BaseModel):
    old_password: str
    new_password: str = Field(..., min_length=12, max_length=72)

    @field_validator('new_password')
    @classmethod
    def password_bytes(cls, value):
        if len(value.encode('utf-8')) > 72:
            raise ValueError('Password maksimal 72 byte UTF-8.')
        return value

class Token(BaseModel):
    user: UserResponse

class TransactionCreate(BaseModel):
    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$", description="Format YYYY-MM-DD")
    type: Literal["masuk", "keluar"]
    category: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = Field(default="", max_length=255)
    penyewa: Optional[str] = Field(default="", max_length=150)
    amount: float = Field(..., gt=0, description="Nominal harus lebih dari Rp 0")

    @field_validator("date")
    @classmethod
    def validate_real_date(cls, v: str) -> str:
        # Pola regex di atas hanya memeriksa format; pastikan tanggalnya
        # benar-benar ada di kalender (tolak mis. 2026-02-30 atau 2026-13-01).
        try:
            datetime.strptime(v, "%Y-%m-%d")
        except ValueError:
            raise ValueError("Tanggal tidak valid (format YYYY-MM-DD).")
        return v

    @field_validator("category", "description", "penyewa")
    @classmethod
    def sanitize_strings(cls, v: Optional[str]) -> str:
        if v is None:
            return ""
        # Escape HTML to prevent Stored XSS
        return html.escape(v.strip())

class TransactionResponse(BaseModel):
    id: str
    date: str
    type: str
    category: str
    description: Optional[str] = ""
    penyewa: Optional[str] = ""
    amount: float
    created_by_name: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True

class AdminPasswordReset(UserChangePassword):
    old_password: str = ''

class TruckSettingSchema(BaseModel):
    nopol: Optional[str] = Field(default="", max_length=30)
    jenis: Optional[str] = Field(default="", max_length=50)
    kapasitas: Optional[str] = Field(default="", max_length=50)
    tahun: Optional[int] = Field(default=None)
    status: Optional[str] = Field(default="", max_length=50)
    cicilan: Optional[float] = Field(default=0.0)

    @field_validator("nopol", "jenis", "kapasitas", "status")
    @classmethod
    def sanitize(cls, v: Optional[str]) -> str:
        if v is None:
            return ""
        return html.escape(v.strip())

    class Config:
        from_attributes = True

class TruckSettingCreate(BaseModel):
    nopol: str = Field(..., min_length=3, max_length=30)
    jenis: Optional[str] = Field(default="", max_length=50)
    kapasitas: Optional[str] = Field(default="", max_length=50)
    tahun: Optional[int] = Field(default=None)
    status: Optional[str] = Field(default="", max_length=50)
    cicilan: Optional[float] = Field(default=0.0)

    @field_validator("nopol", "jenis", "kapasitas", "status")
    @classmethod
    def sanitize(cls, v: Optional[str]) -> str:
        if v is None:
            return ""
        return html.escape(v.strip())

class TruckSettingResponse(BaseModel):
    id: int
    nopol: Optional[str] = ""
    jenis: Optional[str] = ""
    kapasitas: Optional[str] = ""
    tahun: Optional[int] = None
    status: Optional[str] = ""
    cicilan: Optional[float] = 0.0

    class Config:
        from_attributes = True

class DashboardSummary(BaseModel):
    saldo: float
    income_month: float
    expense_month: float
    net_month: float
    month_name: str
    recent_transactions: List[TransactionResponse]
    truck: Optional[TruckSettingSchema] = None
    truck_count: Optional[int] = 0
    trucks: Optional[List[TruckSettingResponse]] = []
