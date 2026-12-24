# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def getter(obj, params)
    obj.instance_eval("@#{params[:field]}")
  end
end
