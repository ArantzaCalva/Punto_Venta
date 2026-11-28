from typing import List, Optional

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str
    password: str


class SaleItem(BaseModel):
    id_producto: int
    cantidad: int = Field(gt=0)


class SaleCreate(BaseModel):
    nombre_cliente: Optional[str] = None
    items: List[SaleItem] = Field(min_length=1)


class ReturnItem(BaseModel):
    id_detalle_venta: int
    cantidad: int = Field(gt=0)


class ReturnCreate(BaseModel):
    id_venta: int
    motivo: str = Field(min_length=1)
    items: List[ReturnItem] = Field(min_length=1)


class InventoryMovement(BaseModel):
    id_producto: int
    tipo_movimiento: str
    cantidad: int = Field(ge=0)
    motivo: str = ""
